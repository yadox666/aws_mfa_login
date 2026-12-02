#!/usr/bin/env python3
"""GTK4/Libadwaita companion UI for the AWS MFA Login GNOME extension.

GNOME Shell extensions must not import Gtk or block the compositor with network
work. This user-level helper owns windows, MFA prompts, and AWS calls; extension.js
only renders the panel menu and reads redacted JSON status.
"""

from __future__ import annotations

import os
import pathlib
import sys
import threading
from typing import Any, Callable

import gi

gi.require_version("Gtk", "4.0")
gi.require_version("Adw", "1")
from gi.repository import Adw, Gio, GLib, GObject, Gtk  # noqa: E402

HELPER_DIR = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HELPER_DIR))

import aws_backend as backend  # noqa: E402


APP_ID = "com.github.yadox666.AWSMFALogin"
try:
    VERSION = (HELPER_DIR.parent / "VERSION").read_text(encoding="utf-8").strip()
except OSError:
    VERSION = "development"


def _markup_escape(value: str) -> str:
    return GLib.markup_escape_text(value)


class Dialogs:
    """Small synchronous wrappers around asynchronous GTK4 dialogs."""

    @staticmethod
    def message(
        parent: Gtk.Window | None,
        title: str,
        body: str,
        *,
        destructive: bool = False,
        confirm: str | None = None,
        cancel: str = "Cancel",
    ) -> bool:
        dialog = Adw.MessageDialog.new(parent, title, body)
        if confirm is None:
            dialog.add_response("ok", "OK")
            dialog.set_default_response("ok")
            dialog.set_close_response("ok")
        else:
            dialog.add_response("cancel", cancel)
            dialog.add_response("confirm", confirm)
            dialog.set_default_response("confirm")
            dialog.set_close_response("cancel")
            if destructive:
                dialog.set_response_appearance(
                    "confirm", Adw.ResponseAppearance.DESTRUCTIVE
                )
            else:
                dialog.set_response_appearance(
                    "confirm", Adw.ResponseAppearance.SUGGESTED
                )
        loop = GLib.MainLoop()
        result = {"response": "cancel"}

        def responded(_dialog: Adw.MessageDialog, response: str) -> None:
            result["response"] = response
            loop.quit()

        dialog.connect("response", responded)
        dialog.present()
        loop.run()
        return result["response"] in {"ok", "confirm"}

    @staticmethod
    def choice(
        parent: Gtk.Window | None,
        title: str,
        body: str,
        choices: list[tuple[str, str]],
        *,
        destructive_ids: set[str] | None = None,
    ) -> str | None:
        dialog = Adw.MessageDialog.new(parent, title, body)
        dialog.add_response("cancel", "Cancel")
        for response_id, label in choices:
            dialog.add_response(response_id, label)
            if destructive_ids and response_id in destructive_ids:
                dialog.set_response_appearance(
                    response_id, Adw.ResponseAppearance.DESTRUCTIVE
                )
        dialog.set_close_response("cancel")
        loop = GLib.MainLoop()
        result: dict[str, str | None] = {"response": None}

        def responded(_dialog: Adw.MessageDialog, response: str) -> None:
            result["response"] = None if response == "cancel" else response
            loop.quit()

        dialog.connect("response", responded)
        dialog.present()
        loop.run()
        return result["response"]

    @staticmethod
    def text_entry(
        parent: Gtk.Window | None,
        title: str,
        body: str,
        placeholder: str,
        *,
        digits_only: bool = False,
        max_length: int = 0,
    ) -> str | None:
        window = Gtk.Window(
            title=title,
            transient_for=parent,
            modal=True,
            resizable=False,
            default_width=420,
        )
        box = Gtk.Box(
            orientation=Gtk.Orientation.VERTICAL,
            spacing=16,
            margin_top=24,
            margin_bottom=24,
            margin_start=24,
            margin_end=24,
        )
        heading = Gtk.Label(label=title, xalign=0)
        heading.add_css_class("title-2")
        description = Gtk.Label(label=body, xalign=0, wrap=True)
        description.add_css_class("dim-label")
        entry = Gtk.Entry(placeholder_text=placeholder, activates_default=True)
        if max_length:
            entry.set_max_length(max_length)
        if digits_only:
            entry.set_input_purpose(Gtk.InputPurpose.DIGITS)
            entry.add_css_class("mfa-entry")
        buttons = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
        buttons.set_halign(Gtk.Align.END)
        cancel = Gtk.Button(label="Cancel")
        submit = Gtk.Button(label="Continue")
        submit.add_css_class("suggested-action")
        submit.set_sensitive(not digits_only)
        buttons.append(cancel)
        buttons.append(submit)
        box.append(heading)
        box.append(description)
        box.append(entry)
        box.append(buttons)
        window.set_child(box)
        window.set_default_widget(submit)
        loop = GLib.MainLoop()
        result: dict[str, str | None] = {"value": None}
        finished = {"value": False}

        def update_submit(field: Gtk.Entry) -> None:
            text = field.get_text()
            submit.set_sensitive(
                bool(text)
                and (
                    not digits_only
                    or (text.isdigit() and (not max_length or len(text) == max_length))
                )
            )

        def finish(value: str | None) -> None:
            if finished["value"]:
                return
            finished["value"] = True
            result["value"] = value
            window.close()
            loop.quit()

        def closed(_window: Gtk.Window) -> bool:
            if not finished["value"]:
                finished["value"] = True
                result["value"] = None
                loop.quit()
            return False

        entry.connect("changed", update_submit)
        submit.connect("clicked", lambda _button: finish(entry.get_text().strip()))
        cancel.connect("clicked", lambda _button: finish(None))
        window.connect("close-request", closed)
        window.present()

        def focus_entry_once() -> bool:
            entry.grab_focus()
            return GLib.SOURCE_REMOVE

        GLib.idle_add(focus_entry_once)
        loop.run()
        return result["value"]


class BusyRunner:
    """Run blocking AWS calls off the GTK main thread."""

    @staticmethod
    def run(
        parent: Gtk.Window | None, title: str, function: Callable[[], Any]
    ) -> Any:
        window = Gtk.Window(
            title=title,
            transient_for=parent,
            modal=True,
            resizable=False,
            default_width=320,
        )
        box = Gtk.Box(
            orientation=Gtk.Orientation.HORIZONTAL,
            spacing=12,
            margin_top=24,
            margin_bottom=24,
            margin_start=24,
            margin_end=24,
        )
        spinner = Gtk.Spinner(spinning=True)
        label = Gtk.Label(label=title)
        box.append(spinner)
        box.append(label)
        window.set_child(box)
        loop = GLib.MainLoop()
        outcome: dict[str, Any] = {}

        def worker() -> None:
            try:
                outcome["value"] = function()
            except Exception as error:  # surfaced verbatim only if user-safe below
                outcome["error"] = error
            GLib.idle_add(done)

        def done() -> bool:
            window.close()
            loop.quit()
            return GLib.SOURCE_REMOVE

        window.present()
        threading.Thread(target=worker, daemon=True).start()
        loop.run()
        if "error" in outcome:
            error = outcome["error"]
            if isinstance(error, backend.AWSMFAError):
                raise error
            raise backend.AWSMFAError("The operation could not be completed.") from error
        return outcome.get("value")


class ProfileRow(Adw.ActionRow):
    def __init__(self, application: "AWSMFAApplication", profile: backend.ProfileStatus):
        super().__init__(title=profile.name, subtitle=profile.status_label)
        self.application = application
        self.profile = profile
        icon_name = {
            "active": "emblem-ok-symbolic",
            "expired": "dialog-warning-symbolic",
            "needs-sign-in": "radio-symbolic",
        }[profile.state]
        icon = Gtk.Image.new_from_icon_name(icon_name)
        icon.add_css_class("profile-status")
        icon.add_css_class("success" if profile.session_valid else "error")
        self.add_prefix(icon)

        if profile.user_name or profile.account_id or profile.key_age_days is not None:
            details = []
            if profile.user_name:
                details.append(f"User: {profile.user_name}")
            if profile.account_id:
                details.append(f"Account: {profile.account_id}")
            if profile.key_age_days is not None:
                details.append(f"Access key: {profile.key_age_days} days old")
            self.set_subtitle(profile.status_label + "\n" + " · ".join(details))

        button = Gtk.MenuButton(icon_name="view-more-symbolic", valign=Gtk.Align.CENTER)
        menu = Gio.Menu()
        if profile.session_valid:
            menu.append("Force new session…", f"app.sign-in::{profile.long_term_name}")
            menu.append("Close session…", f"app.close-session::{profile.long_term_name}")
            menu.append("Open AWS Console…", f"app.open-console::{profile.long_term_name}")
        else:
            menu.append("Sign in", f"app.sign-in::{profile.long_term_name}")
        button.set_menu_model(menu)
        self.add_suffix(button)
        self.set_activatable_widget(button)


class MainWindow(Adw.ApplicationWindow):
    def __init__(self, application: "AWSMFAApplication"):
        super().__init__(
            application=application,
            title="AWS MFA Login",
            default_width=620,
            default_height=680,
        )
        self.application_ref = application
        self.set_size_request(500, 440)

        toolbar = Adw.ToolbarView()
        header = Adw.HeaderBar()
        title = Adw.WindowTitle(title="AWS MFA Login", subtitle="AWS MFA sessions")
        header.set_title_widget(title)
        toolbar.add_top_bar(header)

        root = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=0)
        scroller = Gtk.ScrolledWindow(vexpand=True)
        self.content = Gtk.Box(
            orientation=Gtk.Orientation.VERTICAL,
            spacing=16,
            margin_top=18,
            margin_bottom=18,
            margin_start=18,
            margin_end=18,
        )
        scroller.set_child(self.content)
        root.append(scroller)

        footer = Gtk.Box(
            orientation=Gtk.Orientation.HORIZONTAL,
            spacing=8,
            margin_top=12,
            margin_bottom=12,
            margin_start=18,
            margin_end=18,
        )
        sign_all = Gtk.Button(label="Sign in to all profiles…")
        sign_all.add_css_class("suggested-action")
        sign_all.connect("clicked", lambda _button: application.sign_in_all())
        editor = Gtk.Button(label="Profile Editor…")
        editor.connect("clicked", lambda _button: application.show_profile_editor())
        settings = Gtk.Button(label="Settings…")
        settings.connect("clicked", lambda _button: application.show_settings())
        close = Gtk.Button(label="Close")
        close.connect("clicked", lambda _button: self.close())
        footer.append(sign_all)
        footer.append(editor)
        spacer = Gtk.Box(hexpand=True)
        footer.append(spacer)
        footer.append(settings)
        footer.append(close)
        root.append(Gtk.Separator())
        root.append(footer)
        toolbar.set_content(root)
        self.set_content(toolbar)
        self.refresh()

    def refresh(self) -> None:
        child = self.content.get_first_child()
        while child:
            next_child = child.get_next_sibling()
            self.content.remove(child)
            child = next_child

        if not backend.CREDENTIALS_PATH.exists():
            status = Adw.StatusPage(
                title="No credentials file",
                description="Create your first AWS MFA profile to get started.",
                icon_name="document-new-symbolic",
            )
            button = Gtk.Button(label="Set up AWS credentials…", halign=Gtk.Align.CENTER)
            button.add_css_class("suggested-action")
            button.connect(
                "clicked", lambda _button: self.application_ref.show_profile_editor()
            )
            status.set_child(button)
            self.content.append(status)
            return

        profiles = backend.profile_statuses()
        signed_in = sum(profile.session_valid for profile in profiles)
        heading = Gtk.Label(
            label=f"{signed_in} of {len(profiles)} signed in", xalign=0
        )
        heading.add_css_class("title-2")
        self.content.append(heading)
        if not profiles:
            status = Adw.StatusPage(
                title="No eligible profiles",
                description=f"Profiles must end in {backend.LONG_TERM_SUFFIX}.",
                icon_name="avatar-default-symbolic",
            )
            self.content.append(status)
            return
        group = Adw.PreferencesGroup(title="Profiles")
        for profile in profiles:
            group.add(ProfileRow(self.application_ref, profile))
        self.content.append(group)


class SettingsWindow(Adw.PreferencesWindow):
    def __init__(self, application: "AWSMFAApplication"):
        super().__init__(
            application=application,
            title="AWS MFA Login Settings",
            default_width=560,
            default_height=680,
        )
        self.application_ref = application
        self.values = backend.load_settings()
        page = Adw.PreferencesPage()

        session_group = Adw.PreferencesGroup(title="Sessions")
        duration = Adw.SpinRow.new_with_range(900, 129_000, 900)
        duration.set_title("MFA session duration")
        duration.set_subtitle("Seconds (AWS may enforce a lower account maximum)")
        duration.set_value(self.values["session_duration_seconds"])
        duration.connect(
            "notify::value",
            lambda row, _param: self._set(
                "session_duration_seconds", int(row.get_value())
            ),
        )
        auto = Adw.SwitchRow(title="Auto sign-in when a session expires")
        auto.set_active(self.values["auto_sign_in_on_expire"])
        auto.connect(
            "notify::active",
            lambda row, _param: self._set(
                "auto_sign_in_on_expire", row.get_active()
            ),
        )
        session_group.add(duration)
        session_group.add(auto)
        page.add(session_group)

        key_group = Adw.PreferencesGroup(title="Access keys")
        expiration = Adw.SpinRow.new_with_range(1, 365, 1)
        expiration.set_title("Maximum key age")
        expiration.set_subtitle("Days")
        expiration.set_value(self.values["key_expiration_days"])
        expiration.connect(
            "notify::value",
            lambda row, _param: self._set(
                "key_expiration_days", int(row.get_value())
            ),
        )
        warning = Adw.SpinRow.new_with_range(1, 120, 1)
        warning.set_title("Rotation warning window")
        warning.set_subtitle("Days before the maximum")
        warning.set_value(self.values["key_warning_days"])
        warning.connect(
            "notify::value",
            lambda row, _param: self._set("key_warning_days", int(row.get_value())),
        )
        policy_model = Gtk.StringList.new(
            ["Ask each time", "Deactivate by default", "Delete by default"]
        )
        policy = Adw.ComboRow(title="Extra IAM keys", model=policy_model)
        policy.set_selected(
            {"prompt": 0, "deactivate": 1, "delete": 2}[
                self.values["extra_key_policy"]
            ]
        )
        policy.connect(
            "notify::selected",
            lambda row, _param: self._set(
                "extra_key_policy", ["prompt", "deactivate", "delete"][row.get_selected()]
            ),
        )
        key_group.add(expiration)
        key_group.add(warning)
        key_group.add(policy)
        page.add(key_group)

        notification_group = Adw.PreferencesGroup(title="Notifications")
        enabled = Adw.SwitchRow(title="Enable expiry notifications")
        enabled.set_active(self.values["notifications_enabled"])
        enabled.connect(
            "notify::active",
            lambda row, _param: self._set(
                "notifications_enabled", row.get_active()
            ),
        )
        lead = Adw.SpinRow.new_with_range(1, 120, 1)
        lead.set_title("Notify before expiration")
        lead.set_subtitle("Minutes")
        lead.set_value(self.values["notifications_lead_minutes"])
        lead.connect(
            "notify::value",
            lambda row, _param: self._set(
                "notifications_lead_minutes", int(row.get_value())
            ),
        )
        notification_group.add(enabled)
        notification_group.add(lead)
        page.add(notification_group)

        file_group = Adw.PreferencesGroup(title="Files")
        credentials = Adw.ActionRow(
            title="Credentials file", subtitle=str(backend.CREDENTIALS_PATH)
        )
        open_credentials = Gtk.Button(
            label="Open", valign=Gtk.Align.CENTER, margin_end=8
        )
        open_credentials.connect(
            "clicked",
            lambda _button: Gio.AppInfo.launch_default_for_uri(
                backend.CREDENTIALS_PATH.as_uri(), None
            ),
        )
        credentials.add_suffix(open_credentials)
        logs = Adw.ActionRow(title="Logs", subtitle=str(backend.LOG_DIR))
        open_logs = Gtk.Button(label="Open", valign=Gtk.Align.CENTER, margin_end=8)
        open_logs.connect("clicked", lambda _button: self._open_logs())
        logs.add_suffix(open_logs)
        file_group.add(credentials)
        file_group.add(logs)
        page.add(file_group)

        about_group = Adw.PreferencesGroup(title="About")
        about_group.add(
            Adw.ActionRow(title="AWS MFA Login", subtitle=f"Version {VERSION} · GNOME")
        )
        page.add(about_group)
        self.add(page)

    def _set(self, key: str, value: Any) -> None:
        self.values[key] = value
        backend.save_settings(self.values)

    def _open_logs(self) -> None:
        backend.LOG_DIR.mkdir(mode=0o700, parents=True, exist_ok=True)
        Gio.AppInfo.launch_default_for_uri(backend.LOG_DIR.as_uri(), None)


class ProfileEditorWindow(Adw.Window):
    def __init__(self, application: "AWSMFAApplication"):
        super().__init__(
            transient_for=application.main_window,
            modal=True,
            title="Profile Editor",
            default_width=560,
            default_height=560,
        )
        self.application_ref = application
        toolbar = Adw.ToolbarView()
        toolbar.add_top_bar(Adw.HeaderBar())
        page = Adw.PreferencesPage()
        group = Adw.PreferencesGroup(
            title="AWS profile",
            description=f"Long-term profiles are stored with the {backend.LONG_TERM_SUFFIX} suffix.",
        )
        self.name = Adw.EntryRow(title="Profile name")
        self.access_key = Adw.EntryRow(title="Access key ID")
        self.secret = Adw.PasswordEntryRow(title="Secret access key")
        self.serial = Adw.EntryRow(title="MFA device ARN")
        group.add(self.name)
        group.add(self.access_key)
        group.add(self.secret)
        group.add(self.serial)
        page.add(group)

        actions = Adw.PreferencesGroup()
        save = Gtk.Button(label="Add or update profile", margin_top=8)
        save.add_css_class("suggested-action")
        save.connect("clicked", self._save)
        paste = Gtk.Button(label="Paste received credentials", margin_top=8)
        paste.connect("clicked", self._paste)
        actions.add(save)
        actions.add(paste)

        existing = backend.profile_statuses()
        if existing:
            model = Gtk.StringList.new(["Select profile…"] + [p.name for p in existing])
            chooser = Adw.ComboRow(title="Edit existing profile", model=model)
            chooser.connect("notify::selected", self._load_selected)
            actions.add(chooser)
            delete = Gtk.Button(label="Delete selected profile…", margin_top=8)
            delete.add_css_class("destructive-action")
            delete.connect("clicked", self._delete)
            actions.add(delete)
            self.existing = existing
            self.chooser = chooser
        else:
            self.existing = []
            self.chooser = None
        page.add(actions)
        toolbar.set_content(page)
        self.set_content(toolbar)

    def _load_selected(self, row: Adw.ComboRow, _param: GObject.ParamSpec) -> None:
        index = row.get_selected()
        if index == 0:
            self.name.set_editable(True)
            return
        profile = self.existing[index - 1]
        credentials = backend.load_ini(backend.CREDENTIALS_PATH)
        section = credentials[profile.long_term_name]
        self.name.set_text(profile.name)
        # Renaming would leave the original long-term/session pair behind. Match
        # the macOS editor by keeping an existing profile's name fixed.
        self.name.set_editable(False)
        self.access_key.set_text(section.get("aws_access_key_id", ""))
        self.secret.set_text(section.get("aws_secret_access_key", ""))
        self.serial.set_text(
            section.get("aws_mfa_device", section.get("mfa_serial", ""))
        )

    def _save(self, _button: Gtk.Button) -> None:
        try:
            backend.upsert_profile(
                self.name.get_text(),
                self.access_key.get_text(),
                self.secret.get_text(),
                self.serial.get_text(),
                allow_existing=bool(
                    self.chooser and self.chooser.get_selected() > 0
                ),
            )
        except backend.AWSMFAError as error:
            Dialogs.message(self, "Could not save profile", str(error))
            return
        self.application_ref.refresh_all()
        self.close()

    def _paste(self, _button: Gtk.Button) -> None:
        clipboard = self.get_clipboard()

        def received(_clipboard: Gdk.Clipboard, result: Gio.AsyncResult) -> None:
            try:
                text = clipboard.read_text_finish(result) or ""
            except GLib.Error:
                text = ""
            values: dict[str, str] = {}
            section_name = ""
            for raw_line in text.splitlines():
                line = raw_line.strip()
                if line.startswith("[") and line.endswith("]"):
                    section_name = line[1:-1].strip()
                elif "=" in line:
                    key, value = line.split("=", 1)
                    values[key.strip().lower()] = value.strip()
            editing_existing = bool(
                self.chooser and self.chooser.get_selected() > 0
            )
            if section_name and not editing_existing:
                self.name.set_text(backend.display_name(section_name))
            self.access_key.set_text(values.get("aws_access_key_id", ""))
            self.secret.set_text(values.get("aws_secret_access_key", ""))
            self.serial.set_text(
                values.get("aws_mfa_device", values.get("mfa_serial", ""))
            )

        # Imported lazily because Gdk is needed only for clipboard type annotations.
        from gi.repository import Gdk

        clipboard.read_text_async(None, received)

    def _delete(self, _button: Gtk.Button) -> None:
        if not self.chooser or self.chooser.get_selected() == 0:
            Dialogs.message(self, "Select a profile", "Choose a profile to delete.")
            return
        profile = self.existing[self.chooser.get_selected() - 1]
        confirmation = Dialogs.text_entry(
            self,
            "Delete profile?",
            (
                f"Delete {profile.name}, its temporary session, and matching "
                "config sections?\n\nType DELETE to confirm."
            ),
            "DELETE",
        )
        if confirmation != "DELETE":
            return
        backend.delete_profile(profile.long_term_name)
        self.application_ref.refresh_all()
        self.close()


class AWSMFAApplication(Adw.Application):
    def __init__(self):
        super().__init__(
            application_id=APP_ID,
            flags=Gio.ApplicationFlags.HANDLES_COMMAND_LINE,
        )
        self.main_window: MainWindow | None = None
        self._auth_in_progress = False
        self._install_actions()

    def _install_actions(self) -> None:
        actions: list[tuple[str, Callable, str | None]] = [
            ("show", lambda *_args: self.show_main(), None),
            ("sign-in-all", lambda *_args: self.sign_in_all(), None),
            ("profile-editor", lambda *_args: self.show_profile_editor(), None),
            ("settings", lambda *_args: self.show_settings(), None),
            ("quit", lambda *_args: self.quit(), None),
            ("sign-in", self._action_sign_in, "s"),
            ("close-session", self._action_close_session, "s"),
            ("open-console", self._action_open_console, "s"),
        ]
        for name, callback, parameter_type in actions:
            action = Gio.SimpleAction.new(
                name, GLib.VariantType.new(parameter_type) if parameter_type else None
            )
            action.connect("activate", callback)
            self.add_action(action)

    def do_activate(self) -> None:
        self.show_main()

    def do_command_line(self, command_line: Gio.ApplicationCommandLine) -> int:
        arguments = command_line.get_arguments()[1:]
        command_line.set_exit_status(0)
        if "--sign-in" in arguments:
            index = arguments.index("--sign-in")
            if index + 1 < len(arguments):
                self._defer(
                    self.sign_in,
                    arguments[index + 1],
                    "--force" in arguments,
                )
        elif "--sign-in-all" in arguments:
            self._defer(self.sign_in_all)
        elif "--profile-editor" in arguments:
            self._defer(self.show_profile_editor)
        elif "--settings" in arguments:
            self._defer(self.show_settings)
        elif "--close-session" in arguments:
            index = arguments.index("--close-session")
            if index + 1 < len(arguments):
                self._defer(self.close_session, arguments[index + 1])
        elif "--open-console" in arguments:
            index = arguments.index("--open-console")
            if index + 1 < len(arguments):
                self._defer(self.open_console, arguments[index + 1])
        else:
            self._defer(self.show_main)
        return 0

    def _defer(self, callback: Callable[..., Any], *args: Any) -> None:
        self.hold()

        def run() -> bool:
            try:
                callback(*args)
            finally:
                self.release()
            return GLib.SOURCE_REMOVE

        GLib.idle_add(run)

    def show_main(self) -> bool:
        if self.main_window is None:
            self.main_window = MainWindow(self)
            self.main_window.connect("close-request", self._main_closed)
        self.main_window.refresh()
        self.main_window.present()
        return GLib.SOURCE_REMOVE

    def _main_closed(self, _window: Gtk.Window) -> bool:
        self.main_window = None
        return False

    def refresh_all(self) -> None:
        if self.main_window:
            self.main_window.refresh()

    def show_settings(self) -> bool:
        SettingsWindow(self).present()
        return GLib.SOURCE_REMOVE

    def show_profile_editor(self) -> bool:
        ProfileEditorWindow(self).present()
        return GLib.SOURCE_REMOVE

    def _action_sign_in(
        self, _action: Gio.SimpleAction, parameter: GLib.Variant
    ) -> None:
        self.sign_in(parameter.get_string(), False)

    def _action_close_session(
        self, _action: Gio.SimpleAction, parameter: GLib.Variant
    ) -> None:
        self.close_session(parameter.get_string())

    def _action_open_console(
        self, _action: Gio.SimpleAction, parameter: GLib.Variant
    ) -> None:
        self.open_console(parameter.get_string())

    @property
    def parent(self) -> Gtk.Window | None:
        return self.main_window

    def sign_in(self, profile: str, force: bool = False) -> bool:
        if self._auth_in_progress:
            Dialogs.message(
                self.parent,
                "Sign-in already in progress",
                "Finish or cancel the current authentication window first.",
            )
            return GLib.SOURCE_REMOVE
        self._auth_in_progress = True
        try:
            self._sign_in_impl(profile, force)
        finally:
            self._auth_in_progress = False
        return GLib.SOURCE_REMOVE

    def close_session(self, profile: str) -> bool:
        display = backend.display_name(profile)
        if not Dialogs.message(
            self.parent,
            "Close MFA session?",
            f"Remove the temporary credentials for {display} from "
            "~/.aws/credentials? The long-term profile will be preserved.",
            destructive=True,
            confirm="Close Session",
        ):
            return GLib.SOURCE_REMOVE
        try:
            backend.close_session(profile)
        except backend.AWSMFAError as error:
            Dialogs.message(self.parent, "Could not close session", str(error))
            return GLib.SOURCE_REMOVE
        self.refresh_all()
        self._notify(
            f"Session closed for {display}",
            "Temporary MFA credentials were removed.",
        )
        return GLib.SOURCE_REMOVE

    def _sign_in_impl(self, profile: str, force: bool = False) -> bool:
        statuses = {p.long_term_name: p for p in backend.profile_statuses()}
        status = statuses.get(profile)
        if not status:
            Dialogs.message(self.parent, "Profile not found", backend.display_name(profile))
            return False
        if status.session_valid and not force:
            Dialogs.message(
                self.parent, "Already signed in", status.status_label
            )
            return False
        try:
            credentials = backend.load_ini(backend.CREDENTIALS_PATH)
            config = backend.load_ini(backend.CONFIG_PATH)
            serial = backend.resolve_mfa_serial(profile, credentials, config)
            if not serial:
                discovery_error: backend.AWSMFAError | None = None
                try:
                    devices = BusyRunner.run(
                        self.parent,
                        f"Finding MFA device for {status.name}…",
                        lambda: backend.discover_mfa_devices(profile),
                    )
                except backend.AWSMFAError as error:
                    discovery_error = error
                    devices = []
                compatible = [device for device in devices if backend.is_totp_serial(device)]
                if discovery_error:
                    serial = Dialogs.text_entry(
                        self.parent,
                        "Enter MFA device manually",
                        "Automatic discovery failed. Paste the TOTP MFA ARN.\n\n"
                        f"Details: {discovery_error}",
                        "arn:aws:iam::123456789012:mfa/user",
                    )
                    if not serial:
                        return False
                elif len(compatible) == 1:
                    serial = compatible[0]
                elif len(compatible) > 1:
                    selected = Dialogs.choice(
                        self.parent,
                        "Choose MFA device",
                        f"Several TOTP devices are registered for {status.name}.",
                        [(str(index), device) for index, device in enumerate(compatible)],
                    )
                    if selected is None:
                        return False
                    serial = compatible[int(selected)]
                elif devices:
                    raise backend.AWSMFAError(
                        "Only WebAuthn/U2F devices were found. A TOTP device is required."
                    )
                else:
                    Dialogs.message(
                        self.parent,
                        "No MFA device registered",
                        "Register a TOTP MFA device for this IAM user in AWS, "
                        "then try signing in again.",
                    )
                    return False
                try:
                    backend.persist_mfa_serial(profile, serial)
                except backend.AWSMFAError as error:
                    Dialogs.message(
                        self.parent,
                        "MFA device was not saved",
                        "Sign-in can continue, but the device ARN could not be "
                        f"cached for next time.\n\nDetails: {error}",
                    )
            if not backend.is_totp_serial(serial):
                raise backend.AWSMFAError(
                    "The configured MFA device is not TOTP-compatible."
                )

            settings = backend.load_settings()
            account = backend.account_from_serial(serial)
            for attempt in range(1, backend.MAX_ATTEMPTS + 1):
                hint = f"Profile: {status.name}"
                if account:
                    hint += f"\nAWS account: {account}"
                hint += (
                    f"\nSession length: {settings['session_duration_seconds'] // 3600} hours"
                )
                if attempt > 1:
                    hint += f"\nAttempt {attempt} of {backend.MAX_ATTEMPTS}"
                token = Dialogs.text_entry(
                    self.parent,
                    "Multi-factor authentication",
                    hint,
                    "123456",
                    digits_only=True,
                    max_length=backend.TOKEN_LENGTH,
                )
                if token is None:
                    return False
                try:
                    BusyRunner.run(
                        self.parent,
                        f"Signing in to {status.name}…",
                        lambda: backend.create_session(
                            profile,
                            serial,
                            token,
                            settings["session_duration_seconds"],
                        ),
                    )
                    break
                except backend.AWSAPIError as error:
                    if (
                        error.code
                        in {"AccessDenied", "ValidationError", "InvalidIdentityToken"}
                        and attempt < backend.MAX_ATTEMPTS
                    ):
                        Dialogs.message(
                            self.parent,
                            "Code not accepted",
                            "Check the code in your authenticator and try again.",
                        )
                        continue
                    raise

            maintenance_warnings = []
            try:
                BusyRunner.run(
                    self.parent,
                    f"Refreshing {status.name}…",
                    lambda: backend.refresh_metadata(profile),
                )
            except backend.AWSMFAError as error:
                maintenance_warnings.append(f"Profile details: {error}")
            try:
                self._run_key_maintenance(profile)
            except Exception as error:
                detail = (
                    str(error)
                    if isinstance(error, backend.AWSMFAError)
                    else "The operation could not be completed."
                )
                maintenance_warnings.append(f"Access-key maintenance: {detail}")
            self.refresh_all()
            self._notify(
                f"Signed in to {status.name}",
                "Temporary MFA credentials were saved to ~/.aws/credentials.",
            )
            if maintenance_warnings:
                Dialogs.message(
                    self.parent,
                    "Signed in with a maintenance warning",
                    "\n".join(maintenance_warnings),
                )
        except backend.AWSMFAError as error:
            Dialogs.message(self.parent, "Sign-in failed", str(error))
            return False
        return True

    def sign_in_all(self) -> bool:
        if self._auth_in_progress:
            Dialogs.message(
                self.parent,
                "Sign-in already in progress",
                "Finish or cancel the current authentication window first.",
            )
            return GLib.SOURCE_REMOVE
        self._auth_in_progress = True
        try:
            for profile in backend.profile_statuses():
                if not profile.session_valid:
                    if not self._sign_in_impl(profile.long_term_name):
                        break
        finally:
            self._auth_in_progress = False
        return GLib.SOURCE_REMOVE

    def _run_key_maintenance(self, profile: str) -> None:
        try:
            keys = BusyRunner.run(
                self.parent,
                "Checking access keys…",
                lambda: backend.list_access_keys(profile),
            )
        except backend.AWSMFAError:
            return
        credentials = backend.load_ini(backend.CREDENTIALS_PATH)
        current = credentials[profile].get("aws_access_key_id", "")
        settings = backend.load_settings()
        for item in [key for key in keys if key["accessKeyId"] != current]:
            action = settings["extra_key_policy"]
            if action == "prompt":
                action = Dialogs.choice(
                    self.parent,
                    "Extra IAM access key",
                    f"{item['accessKeyId']} is {item['status']}. Only one key is recommended.",
                    [("deactivate", "Deactivate"), ("delete", "Delete")],
                    destructive_ids={"delete"},
                )
            if action == "deactivate" and item["status"] != "Inactive":
                if Dialogs.message(
                    self.parent,
                    "Deactivate extra key?",
                    item["accessKeyId"],
                    confirm="Deactivate",
                ):
                    BusyRunner.run(
                        self.parent,
                        "Deactivating access key…",
                        lambda key=item["accessKeyId"]: backend.update_access_key(
                            profile, key, "Inactive"
                        ),
                    )
            elif action == "delete":
                if Dialogs.message(
                    self.parent,
                    "Delete extra key permanently?",
                    item["accessKeyId"],
                    destructive=True,
                    confirm="Delete",
                ):
                    BusyRunner.run(
                        self.parent,
                        "Deleting access key…",
                        lambda key=item["accessKeyId"]: backend.delete_access_key(
                            profile, key
                        ),
                    )
        current_item = next(
            (key for key in keys if key["accessKeyId"] == current), None
        )
        if not current_item or current_item["ageDays"] is None:
            return
        age = current_item["ageDays"]
        days_left = settings["key_expiration_days"] - age
        if age < settings["key_expiration_days"] and days_left > settings["key_warning_days"]:
            return
        if not Dialogs.message(
            self.parent,
            "Key rotation required"
            if age >= settings["key_expiration_days"]
            else "Key rotation recommended",
            (
                f"The key for {backend.display_name(profile)} is {age} days old.\n\n"
                "A new key will replace it in ~/.aws/credentials. The old secret "
                "will be backed up to ~/.aws/credentials.deactivated."
            ),
            confirm="Rotate key",
        ):
            return
        old_key = BusyRunner.run(
            self.parent, "Rotating access key…", lambda: backend.rotate_access_key(profile)
        )
        retire_action = settings["extra_key_policy"]
        if retire_action == "prompt":
            retire_action = Dialogs.choice(
                self.parent,
                "Previous access key",
                (
                    "The replacement key is saved. Choose what to do with the "
                    f"previous key {old_key}."
                ),
                [("deactivate", "Deactivate"), ("delete", "Delete")],
                destructive_ids={"delete"},
            )
        if retire_action == "deactivate" and Dialogs.message(
            self.parent,
            "Deactivate previous key?",
            f"Deactivate {old_key}? It can be reactivated in the AWS Console.",
            confirm="Deactivate",
        ):
            BusyRunner.run(
                self.parent,
                "Deactivating previous key…",
                lambda: backend.update_access_key(profile, old_key, "Inactive"),
            )
        elif retire_action == "delete" and Dialogs.message(
            self.parent,
            "Delete previous key permanently?",
            old_key,
            destructive=True,
            confirm="Delete",
        ):
            BusyRunner.run(
                self.parent,
                "Deleting previous key…",
                lambda: backend.delete_access_key(profile, old_key),
            )

    def open_console(self, profile: str) -> None:
        status = next(
            (p for p in backend.profile_statuses() if p.long_term_name == profile), None
        )
        if not status:
            return
        account = status.account_id
        if not account:
            credentials = backend.load_ini(backend.CREDENTIALS_PATH)
            config = backend.load_ini(backend.CONFIG_PATH)
            account = backend.account_from_serial(
                backend.resolve_mfa_serial(profile, credentials, config)
            )
        if not account:
            Dialogs.message(
                self.parent,
                "Cannot open AWS Console",
                "The AWS account ID is not known. Sign in once first.",
            )
            return
        Gio.AppInfo.launch_default_for_uri(
            f"https://{account}.signin.aws.amazon.com/console", None
        )

    def _notify(self, title: str, body: str) -> None:
        settings = backend.load_settings()
        if not settings["notifications_enabled"]:
            return
        notification = Gio.Notification.new(title)
        notification.set_body(body)
        notification.set_icon(Gio.ThemedIcon.new("dialog-password-symbolic"))
        self.send_notification(None, notification)


def main() -> int:
    # Keep helper-owned files private even if the user's shell umask is permissive.
    os.umask(0o077)
    application = AWSMFAApplication()
    return application.run(sys.argv)


if __name__ == "__main__":
    raise SystemExit(main())
