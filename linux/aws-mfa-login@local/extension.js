/*
 * AWS MFA Login for GNOME Shell 46–51.
 *
 * SECURITY NOTES:
 * - This compositor-process code never reads or receives AWS credential values.
 * - The helper's `status` command returns redacted profile/session metadata only.
 * - Commands use fixed argv arrays; no shell parsing or credential-bearing arguments.
 * - All subprocess and file work is asynchronous to avoid blocking GNOME Shell.
 */

import Gio from 'gi://Gio';
import GLib from 'gi://GLib';
import GObject from 'gi://GObject';
import Clutter from 'gi://Clutter';
import St from 'gi://St';

import {Extension, gettext as _} from 'resource:///org/gnome/shell/extensions/extension.js';
import * as Main from 'resource:///org/gnome/shell/ui/main.js';
import * as PanelMenu from 'resource:///org/gnome/shell/ui/panelMenu.js';
import * as PopupMenu from 'resource:///org/gnome/shell/ui/popupMenu.js';

const REFRESH_SECONDS = 60;

class AWSMFAIndicator extends PanelMenu.Button {
    static {
        GObject.registerClass(this);
    }

    constructor(extension) {
        super(0.0, _('AWS MFA Login'), false);
        this._extension = extension;
        this._profiles = [];
        this._signedInCount = 0;
        this._refreshing = false;
        this._metadataRefreshing = false;
        this._deliveredNotifications = new Set();
        this._autoSignInDelivered = new Set();

        const box = new St.BoxLayout({
            style_class: 'panel-status-menu-box',
        });
        this._icon = new St.Icon({
            gicon: Gio.icon_new_for_string(
                `${extension.path}/icons/key-symbolic.svg`
            ),
            style_class: 'system-status-icon',
        });
        this._badge = new St.Label({
            text: '',
            y_align: Clutter.ActorAlign.CENTER,
            style_class: 'aws-mfa-panel-badge',
        });
        box.add_child(this._icon);
        box.add_child(this._badge);
        this.add_child(box);

        this.menu.connectObject(
            'open-state-changed',
            (_menu, open) => {
                if (open)
                    this.refresh(true);
            },
            this
        );

        this._renderLoading();
        this.refresh(true);
        this._timerId = GLib.timeout_add_seconds(
            GLib.PRIORITY_DEFAULT,
            REFRESH_SECONDS,
            () => {
                this.refresh(false);
                return GLib.SOURCE_CONTINUE;
            }
        );
    }

    destroy() {
        if (this._timerId) {
            GLib.source_remove(this._timerId);
            this._timerId = 0;
        }
        this.menu.disconnectObject(this);
        super.destroy();
    }

    async refresh(userInitiated = false) {
        if (this._refreshing)
            return;
        this._refreshing = true;
        try {
            const result = await this._extension.runBackend(['status']);
            if (result.exitStatus !== 0)
                throw new Error(_('The status helper failed.'));
            const payload = JSON.parse(result.stdout);
            if (!payload || !Array.isArray(payload.profiles))
                throw new Error(_('The status helper returned invalid data.'));
            this._profiles = payload.profiles;
            this._signedInCount = Number(payload.signedInCount ?? 0);
            this._settings = payload.settings ?? {};
            this._render(payload);
            this._evaluateNotifications();
            if (userInitiated)
                this._refreshMetadataInBackground();
        } catch (error) {
            console.error(`AWS MFA Login: ${error.message}`);
            this._renderError(error.message, userInitiated);
        } finally {
            this._refreshing = false;
        }
    }

    async _refreshMetadataInBackground() {
        if (this._metadataRefreshing || this._profiles.length === 0)
            return;
        this._metadataRefreshing = true;
        try {
            await this._extension.runBackend(['refresh-all-metadata']);
            await this.refresh(false);
        } catch (error) {
            // Metadata is optional; local session state remains authoritative.
            console.debug(`AWS MFA Login: metadata refresh skipped: ${error.message}`);
        } finally {
            this._metadataRefreshing = false;
        }
    }

    _renderLoading() {
        this.menu.removeAll();
        const item = new PopupMenu.PopupMenuItem(_('Loading AWS profiles…'), {
            reactive: false,
        });
        this.menu.addMenuItem(item);
    }

    _renderError(message, userInitiated) {
        this._badge.text = '!';
        this._icon.gicon = Gio.ThemedIcon.new('dialog-warning-symbolic');
        this.menu.removeAll();
        const title = new PopupMenu.PopupMenuItem(
            _('AWS MFA Login is unavailable'),
            {reactive: false}
        );
        title.label.add_style_class_name('aws-mfa-error-label');
        this.menu.addMenuItem(title);
        const detail = new PopupMenu.PopupMenuItem(message, {reactive: false});
        this.menu.addMenuItem(detail);
        const retry = new PopupMenu.PopupMenuItem(_('Retry'));
        retry.connect('activate', () => this.refresh(true));
        this.menu.addMenuItem(retry);
        const show = new PopupMenu.PopupMenuItem(_('Show Window'));
        show.connect('activate', () => this._extension.launchHelper([]));
        this.menu.addMenuItem(show);
        if (userInitiated)
            Main.notify(_('AWS MFA Login'), message);
    }

    _render(payload) {
        this._icon.gicon = this._signedInCount > 0
            ? Gio.icon_new_for_string(`${this._extension.path}/icons/key-symbolic.svg`)
            : Gio.ThemedIcon.new('dialog-warning-symbolic');
        this._badge.text = this._signedInCount > 0
            ? String(Math.min(this._signedInCount, 9)) +
                (this._signedInCount > 9 ? '+' : '')
            : '';
        this.accessible_name = _(
            `AWS MFA Login, ${this._signedInCount} signed in`
        );
        this.menu.removeAll();

        const header = new PopupMenu.PopupMenuItem(
            payload.profiles.length > 0
                ? _(`${this._signedInCount} of ${payload.profiles.length} signed in`)
                : _('Profiles'),
            {reactive: false}
        );
        header.label.add_style_class_name('aws-mfa-section-title');
        this.menu.addMenuItem(header);

        if (payload.credentialsFileMissing) {
            const missing = new PopupMenu.PopupMenuItem(
                _('No ~/.aws/credentials file exists.'),
                {reactive: false}
            );
            this.menu.addMenuItem(missing);
        } else if (payload.profiles.length === 0) {
            const empty = new PopupMenu.PopupMenuItem(_('No eligible profiles.'), {
                reactive: false,
            });
            this.menu.addMenuItem(empty);
        } else {
            for (const profile of payload.profiles)
                this._addProfile(profile);
        }

        this.menu.addMenuItem(new PopupMenu.PopupSeparatorMenuItem());

        const signAll = new PopupMenu.PopupMenuItem(
            _('Sign in to all profiles…')
        );
        signAll.setSensitive(payload.profiles.length > 0);
        signAll.connect('activate', () =>
            this._extension.launchHelper(['--sign-in-all'])
        );
        this.menu.addMenuItem(signAll);

        const editor = new PopupMenu.PopupMenuItem(_('Profile Editor…'));
        editor.connect('activate', () =>
            this._extension.launchHelper(['--profile-editor'])
        );
        this.menu.addMenuItem(editor);

        this.menu.addMenuItem(new PopupMenu.PopupSeparatorMenuItem());

        const settings = new PopupMenu.PopupMenuItem(_('Settings…'));
        settings.connect('activate', () =>
            this._extension.launchHelper(['--settings'])
        );
        this.menu.addMenuItem(settings);

        const show = new PopupMenu.PopupMenuItem(_('Show Window'));
        show.connect('activate', () => this._extension.launchHelper([]));
        this.menu.addMenuItem(show);
    }

    _addProfile(profile) {
        // Emoji are intentional: native PopupSubMenuMenuItem can discard custom
        // icon actors on some Shell releases, while these status marks stay visible.
        const indicator = profile.sessionValid ? '🟢' : '🔴';
        const item = new PopupMenu.PopupSubMenuMenuItem(
            `${indicator}  ${profile.name}`
        );

        if (profile.userName) {
            item.menu.addMenuItem(
                new PopupMenu.PopupMenuItem(
                    _(`User: ${profile.userName}`),
                    {reactive: false}
                )
            );
        }
        if (profile.accountId) {
            item.menu.addMenuItem(
                new PopupMenu.PopupMenuItem(
                    _(`Account: ${profile.accountId}`),
                    {reactive: false}
                )
            );
        }
        if (profile.keyAgeDays !== null && profile.keyAgeDays !== undefined) {
            item.menu.addMenuItem(
                new PopupMenu.PopupMenuItem(
                    _(`Access key age: ${profile.keyAgeDays} days`),
                    {reactive: false}
                )
            );
        }
        item.menu.addMenuItem(
            new PopupMenu.PopupMenuItem(profile.statusLabel, {reactive: false})
        );
        item.menu.addMenuItem(new PopupMenu.PopupSeparatorMenuItem());

        const signIn = new PopupMenu.PopupMenuItem(
            profile.sessionValid ? _('Force new session…') : _('Sign in')
        );
        signIn.connect('activate', () =>
            this._extension.launchHelper([
                '--sign-in',
                profile.longTermName,
                ...(profile.sessionValid ? ['--force'] : []),
            ])
        );
        item.menu.addMenuItem(signIn);

        if (profile.sessionValid) {
            const closeSession = new PopupMenu.PopupMenuItem(
                _('Close session…')
            );
            closeSession.connect('activate', () =>
                this._extension.launchHelper([
                    '--close-session',
                    profile.longTermName,
                ])
            );
            item.menu.addMenuItem(closeSession);

            const consoleItem = new PopupMenu.PopupMenuItem(
                _('Open AWS Console…')
            );
            consoleItem.connect('activate', () =>
                this._extension.launchHelper([
                    '--open-console',
                    profile.longTermName,
                ])
            );
            item.menu.addMenuItem(consoleItem);
        }
        this.menu.addMenuItem(item);
    }

    _evaluateNotifications() {
        const enabled = Boolean(this._settings?.notifications_enabled);
        const leadMinutes = Number(
            this._settings?.notifications_lead_minutes ?? 15
        );
        const autoSignIn = Boolean(
            this._settings?.auto_sign_in_on_expire
        );
        const now = Date.now();
        let autoSignInStarted = false;
        for (const profile of this._profiles) {
            if (!profile.expiration)
                continue;
            const expiration = Date.parse(profile.expiration);
            if (!Number.isFinite(expiration))
                continue;
            const identity = `${profile.longTermName}:${profile.expiration}`;
            const millisecondsLeft = expiration - now;
            if (
                enabled &&
                millisecondsLeft > 0 &&
                millisecondsLeft <= leadMinutes * 60_000
            ) {
                const key = `expiring:${identity}`;
                if (!this._deliveredNotifications.has(key)) {
                    this._deliveredNotifications.add(key);
                    Main.notify(
                        _(`${profile.name} session expiring`),
                        _(`Sign in again within ${Math.max(
                            1,
                            Math.ceil(millisecondsLeft / 60_000)
                        )} minutes.`)
                    );
                }
            } else if (enabled && millisecondsLeft <= 0) {
                const key = `expired:${identity}`;
                if (!this._deliveredNotifications.has(key)) {
                    this._deliveredNotifications.add(key);
                    Main.notify(
                        _(`${profile.name} session expired`),
                        _('Open AWS MFA Login to sign in again.')
                    );
                }
            }
            if (
                autoSignIn &&
                !autoSignInStarted &&
                millisecondsLeft <= 0 &&
                !this._autoSignInDelivered.has(identity)
            ) {
                autoSignInStarted = true;
                this._autoSignInDelivered.add(identity);
                this._extension.launchHelper([
                    '--sign-in',
                    profile.longTermName,
                ]);
            }
            const keyAgeDays = Number(profile.keyAgeDays);
            const keyLimitDays = Number(
                this._settings?.key_expiration_days ?? 365
            );
            if (
                enabled &&
                Number.isFinite(keyAgeDays) &&
                keyAgeDays >= keyLimitDays
            ) {
                const key = `rotation:${profile.longTermName}:${keyAgeDays}`;
                if (!this._deliveredNotifications.has(key)) {
                    this._deliveredNotifications.add(key);
                    Main.notify(
                        _(`${profile.name} key rotation required`),
                        _(`The long-term access key is ${keyAgeDays} days old.`)
                    );
                }
            }
        }
    }
}

export default class AWSMFALoginExtension extends Extension {
    enable() {
        this._indicator = new AWSMFAIndicator(this);
        Main.panel.addToStatusArea(this.uuid, this._indicator, 1, 'right');
    }

    disable() {
        this._indicator?.destroy();
        this._indicator = null;
    }

    get _python() {
        return GLib.find_program_in_path('python3') ?? '/usr/bin/python3';
    }

    get _backendPath() {
        return `${this.path}/helpers/aws_backend.py`;
    }

    get _appPath() {
        return `${this.path}/helpers/app.py`;
    }

    async runBackend(args) {
        const process = Gio.Subprocess.new(
            [this._python, this._backendPath, ...args],
            Gio.SubprocessFlags.STDOUT_PIPE |
                Gio.SubprocessFlags.STDERR_SILENCE
        );
        const [stdout] = await new Promise((resolve, reject) => {
            process.communicate_utf8_async(null, null, (source, result) => {
                try {
                    const [, output] = source.communicate_utf8_finish(result);
                    resolve([output ?? '']);
                } catch (error) {
                    reject(error);
                }
            });
        });
        return {
            stdout,
            exitStatus: process.get_exit_status(),
        };
    }

    launchHelper(args) {
        try {
            Gio.Subprocess.new(
                [this._python, this._appPath, ...args],
                Gio.SubprocessFlags.NONE
            );
        } catch (error) {
            console.error(`AWS MFA Login: could not launch UI: ${error.message}`);
            Main.notify(
                _('AWS MFA Login'),
                _('Could not open the helper application. Install GTK4, Libadwaita, and Python GObject bindings.')
            );
        }
    }
}
