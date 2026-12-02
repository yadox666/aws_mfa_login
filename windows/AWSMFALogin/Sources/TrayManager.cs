using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Drawing;
using System.Windows.Forms;
using AWSMFALogin.Sources;
using Application = System.Windows.Application;
using Clipboard = System.Windows.Clipboard;
using WinFormsTimer = System.Windows.Forms.Timer;

namespace AWSMFALogin.Sources;

/// <summary>
/// Owns the system tray <see cref="NotifyIcon"/> and rebuilds the context menu in response to
/// <see cref="AppModel.StateChanged"/> events. Mirrors the macOS MenuBarExtra structure.
/// </summary>
internal sealed class TrayManager : IDisposable
{
    private static readonly int[] SessionDurationPresets = { 3600, 14_400, 28_800, 43_200, 86_400, 129_000 };
    private static readonly int[] KeyExpirationPresets = { 90, 180, 270, 365 };
    private static readonly int[] KeyWarningPresets = { 7, 14, 30, 60 };
    private static readonly int[] NotificationLeadPresets = { 5, 10, 15, 30, 60 };

    private readonly AppModel _model = new();
    private NotifyIcon? _notifyIcon;
    private ContextMenuStrip? _contextMenu;
    private WinFormsTimer? _refreshTimer;
    private UserNotificationsService? _notifications;
    /// <summary>
    /// Cached signed-in count last rendered into the tray <see cref="Icon"/>. We only
    /// rebuild + swap the icon (and dispose the previous one) when this changes, which
    /// avoids per-tick GDI churn from the 60s refresh timer.
    /// </summary>
    private int _lastBadgeCount = int.MinValue;
    /// <summary>
    /// Set while <see cref="OnMenuOpening"/> drives a synchronous refresh so the resulting
    /// <see cref="AppModel.StateChanged"/> callback doesn't rebuild the menu a second time
    /// (the opening handler rebuilds once, afterwards, from the freshest state).
    /// </summary>
    private bool _suppressMenuPopulate;

    public void Start()
    {
        _notifyIcon = new NotifyIcon
        {
            Icon = TrayIconFactory.CreateTrayIcon(_model.Profiles.Count == 0 ? 0 : SignedInCount()),
            Text = MfaConstants.AppDisplayName,
            Visible = true,
        };
        _lastBadgeCount = _model.Profiles.Count == 0 ? 0 : SignedInCount();
        _notifyIcon.MouseUp += (_, e) =>
        {
            if (e.Button is MouseButtons.Left or MouseButtons.Right)
            {
                // If an MFA / ARN / picker dialog is open but buried under
                // another foreground window, this click is the user's way of
                // saying "where did the dialog go?". Surface it before (or
                // alongside) showing the menu.
                UiPrompts.BringActivePromptToFront();
            }
            if (e.Button == MouseButtons.Left)
            {
                // Right-click: WndProc already called ShowContextMenu() automatically
                // before MouseUp fires, so we must not call it a second time or we'll
                // trigger a double-open that can race with the Opening event handler.
                // Left-click: WinForms does NOT show the menu automatically, so we
                // must force it open here.
                ShowMenu();
            }
        };

        // One persistent ContextMenuStrip for the lifetime of the tray icon. We never swap
        // the instance — we repopulate its Items. Swapping or disposing the strip while it
        // is on screen dismisses it under the user's cursor (the "menu flashes open then
        // closes" bug).
        _contextMenu = new ContextMenuStrip();
        _contextMenu.Opening += OnMenuOpening;
        _notifyIcon.ContextMenuStrip = _contextMenu;

        _model.StateChanged += OnStateChanged;
        PopulateMenuItems();

        _notifications = new UserNotificationsService(_notifyIcon, _model);
        _notifications.SignInRequested += longTerm =>
        {
            AppLogger.Info($"Notification click: forced sign-in for {longTerm}");
            _model.SignIn(longTerm, force: true);
        };

        // One-off info toasts (e.g. Open AWS Console) bypass the menu banner and go
        // straight to the OS notification system.
        _model.InfoNotificationRequested += (title, body) =>
        {
            _notifications?.NotifyInfo(title, body);
        };

        _model.PollTickEvaluated += EvaluateNotificationTriggers;
        _refreshTimer = new WinFormsTimer { Interval = 60_000 };
        _refreshTimer.Tick += (_, _) => _model.RefreshProfiles(clearBanner: false);
        _refreshTimer.Start();
    }

    private void EvaluateNotificationTriggers()
    {
        if (_notifications is null) return;
        var prefs = _model.Preferences;
        var leadMinutes = prefs.NotificationsLeadMinutes;
        var nowUtc = DateTime.UtcNow;
        bool autoTriggeredThisTick = false;

        foreach (var row in _model.Profiles)
        {
            var display = row.DisplayName;
            if (row.Expiration is DateTime exp)
            {
                if (row.SessionValid)
                {
                    var secsLeft = (exp - nowUtc).TotalSeconds;
                    if (secsLeft > 0 && secsLeft <= leadMinutes * 60)
                    {
                        var minutesLeft = Math.Max(1, (int)Math.Ceiling(secsLeft / 60));
                        _notifications.NotifySessionExpiringSoon(row.LongTermName, display, exp, minutesLeft);
                    }
                }
                else
                {
                    _notifications.NotifySessionExpired(row.LongTermName, display, exp);

                    if (prefs.AutoSignInOnExpire && !autoTriggeredThisTick && !_model.IsWorking)
                    {
                        if (_model.TryReserveAutoSignInTrigger(row.LongTermName, exp))
                        {
                            autoTriggeredThisTick = true;
                            AppLogger.Info($"Auto sign-in: opening MFA panel for expired profile {display}");
                            _model.SignIn(row.LongTermName, force: false);
                        }
                    }
                }
            }

            var meta = _model.MetadataFor(row.LongTermName);
            if (meta?.KeyAgeDays is int age && age >= prefs.AwsKeyExpirationDays)
            {
                _notifications.NotifyRotationRequired(row.LongTermName, display, age, prefs.AwsKeyExpirationDays);
            }
        }
    }

    private void ShowMenu()
    {
        if (_notifyIcon is null || _contextMenu is null) return;
        // Some Windows versions ignore ContextMenuStrip on left-click without forcing it open.
        var method = typeof(NotifyIcon).GetMethod("ShowContextMenu", System.Reflection.BindingFlags.Instance | System.Reflection.BindingFlags.NonPublic);
        if (method is not null)
        {
            method.Invoke(_notifyIcon, null);
        }
        else
        {
            _contextMenu.Show(Cursor.Position);
        }
    }

    private int SignedInCount()
    {
        int n = 0;
        foreach (var p in _model.Profiles)
        {
            if (p.SessionValid) n++;
        }
        return n;
    }

    /// <summary>
    /// Re-render the tray icon with an up-to-date signed-in count badge. Cheap no-op when the
    /// count hasn't changed since the last render — important because <see cref="OnStateChanged"/>
    /// fires on every state change including the per-minute timer tick.
    /// </summary>
    private void RefreshTrayBadge()
    {
        if (_notifyIcon is null) return;
        var count = SignedInCount();
        if (count == _lastBadgeCount) return;

        var newIcon = TrayIconFactory.CreateTrayIcon(count);
        var oldIcon = _notifyIcon.Icon;
        _notifyIcon.Icon = newIcon;
        _notifyIcon.Text = _model.Profiles.Count == 0
            ? MfaConstants.AppDisplayName
            : $"{MfaConstants.AppDisplayName} \u00b7 {count} of {_model.Profiles.Count} signed in";
        oldIcon?.Dispose();
        _lastBadgeCount = count;
    }

    /// <summary>
    /// Fired just before the tray menu is shown. Re-reads <c>~/.aws/credentials</c>
    /// synchronously (cheap) and kicks off an async AWS metadata refresh
    /// (<c>STS:GetCallerIdentity</c> / <c>IAM:ListAccessKeys</c>, subject to the 60s
    /// throttle), then rebuilds the menu items from the freshest local state so the
    /// menu is correct the instant it appears. Late-arriving metadata updates the tray
    /// badge live and is reflected the next time the menu opens — we deliberately never
    /// mutate a menu that is already on screen.
    /// </summary>
    private void OnMenuOpening(object? sender, CancelEventArgs e)
    {
        _suppressMenuPopulate = true;
        try
        {
            _model.RefreshProfiles(clearBanner: false, refreshMetadata: true);
        }
        finally
        {
            _suppressMenuPopulate = false;
        }
        PopulateMenuItems();
    }

    /// <summary>
    /// Reacts to <see cref="AppModel.StateChanged"/> (timer tick, sign-in completion,
    /// async metadata arrival). Always refreshes the tray badge; only rebuilds the menu
    /// when it is closed, since mutating a visible <see cref="ContextMenuStrip"/> dismisses
    /// it under the user's cursor.
    /// </summary>
    private void OnStateChanged()
    {
        RefreshTrayBadge();
        if (_suppressMenuPopulate) return;
        if (_contextMenu is { Visible: false })
        {
            PopulateMenuItems();
        }
    }

    /// <summary>
    /// Clear and rebuild the persistent context menu's items from the current model state.
    /// The previous items (and their per-profile glyph bitmaps) are disposed first so
    /// repeated opens don't leak GDI handles.
    /// </summary>
    private void PopulateMenuItems()
    {
        var menu = _contextMenu;
        if (menu is null) return;

        var previous = new List<ToolStripItem>(menu.Items.Count);
        foreach (ToolStripItem existing in menu.Items) previous.Add(existing);
        menu.Items.Clear();
        foreach (var item in previous) DisposeMenuItem(item);

        if (_model.CredentialsFileMissing)
        {
            menu.Items.Add(MakeDisabledLabel("No %USERPROFILE%\\.aws\\credentials file exists."));
            menu.Items.Add(new ToolStripMenuItem("How to set up ~/.aws…", null, (_, _) => _model.ShowConfigurationHelp()));
            menu.Items.Add(new ToolStripSeparator());
        }
        else if (!string.IsNullOrEmpty(_model.Banner))
        {
            menu.Items.Add(MakeDisabledLabel(Truncate(_model.Banner!, 96)));
            menu.Items.Add(new ToolStripSeparator());
        }

        if (_model.Profiles.Count == 0)
        {
            if (string.IsNullOrEmpty(_model.Banner) && !_model.CredentialsFileMissing)
            {
                menu.Items.Add(MakeDisabledLabel("No eligible profiles."));
            }
        }
        else
        {
            int signedIn = 0;
            foreach (var p in _model.Profiles)
            {
                if (p.SessionValid) signedIn++;
            }
            menu.Items.Add(MakeDisabledLabel($"Profiles · {signedIn} of {_model.Profiles.Count} signed in"));

            foreach (var profile in _model.Profiles)
            {
                menu.Items.Add(BuildProfileItem(profile));
            }
        }

        menu.Items.Add(new ToolStripSeparator());

        var signInAll = new ToolStripMenuItem("Sign in to all profiles…", null, (_, _) => _model.SignInAll())
        {
            Enabled = !_model.IsWorking && _model.Profiles.Count > 0,
        };
        menu.Items.Add(signInAll);

        var profileEditor = new ToolStripMenuItem("Profile Editor…", null, (_, _) => _model.ShowProfileEditor())
        {
            Enabled = !_model.IsWorking,
        };
        menu.Items.Add(profileEditor);

        menu.Items.Add(new ToolStripSeparator());
        menu.Items.Add(BuildSettingsMenu());
        menu.Items.Add(new ToolStripSeparator());
        menu.Items.Add(new ToolStripMenuItem("Quit", null, (_, _) => System.Windows.Application.Current.Shutdown()));
    }

    /// <summary>Recursively dispose a menu item, its submenu items, and any glyph image.</summary>
    private static void DisposeMenuItem(ToolStripItem item)
    {
        if (item is ToolStripMenuItem mi)
        {
            var children = new List<ToolStripItem>(mi.DropDownItems.Count);
            foreach (ToolStripItem child in mi.DropDownItems) children.Add(child);
            foreach (var child in children) DisposeMenuItem(child);
        }
        item.Image?.Dispose();
        item.Dispose();
    }

    private ToolStripMenuItem BuildProfileItem(ProfileRow profile)
    {
        var item = new ToolStripMenuItem(profile.DisplayName)
        {
            Image = TrayIconFactory.RenderStatusGlyph(profile.Bucket),
            ToolTipText = profile.StatusLabel,
        };
        if (profile.SessionValid)
        {
            item.Font = new System.Drawing.Font(item.Font, System.Drawing.FontStyle.Bold);
        }

        AddMetadataHeader(item.DropDownItems, profile);
        item.DropDownItems.Add(MakeDisabledLabel(profile.StatusLabel));
        item.DropDownItems.Add(new ToolStripSeparator());
        if (profile.SessionValid)
        {
            var force = new ToolStripMenuItem("Force new session…", null, (_, _) => _model.SignIn(profile.LongTermName, force: true))
            {
                Enabled = !_model.IsWorking,
            };
            item.DropDownItems.Add(force);
            var closeSession = new ToolStripMenuItem("Close session…", null, (_, _) => _model.CloseSession(profile.LongTermName))
            {
                Enabled = !_model.IsWorking,
            };
            item.DropDownItems.Add(closeSession);
        }
        else
        {
            var signIn = new ToolStripMenuItem("Sign in", null, (_, _) => _model.SignIn(profile.LongTermName, force: false))
            {
                Enabled = !_model.IsWorking,
            };
            item.DropDownItems.Add(signIn);
        }
        // Always-available deep link to the IAM user sign-in page for this account.
        // Pure URL launch — no STS / federation / credentials touched.
        item.DropDownItems.Add(new ToolStripSeparator());
        var openConsole = new ToolStripMenuItem("Open AWS Console…", null, (_, _) => _model.OpenConsole(profile.LongTermName));
        item.DropDownItems.Add(openConsole);
        return item;
    }

    /// <summary>
    /// Adds the User / Account / Access-key-age rows at the top of a profile submenu, mirroring
    /// the macOS layout. Items are bigger and bold for the rotation warning so they stand out.
    /// </summary>
    private void AddMetadataHeader(ToolStripItemCollection items, ProfileRow profile)
    {
        var meta = _model.MetadataFor(profile.LongTermName);
        if (meta is null) return;

        bool hasUser = !string.IsNullOrEmpty(meta.UserName);
        bool hasAccount = !string.IsNullOrEmpty(meta.AccountId);
        bool hasAge = meta.KeyAgeDays is not null;
        if (!hasUser && !hasAccount && !hasAge) return;

        if (hasUser)
        {
            items.Add(MakeBigDisabledLabel($"\u2139 User: {meta.UserName}"));
        }
        if (hasAccount)
        {
            items.Add(MakeBigDisabledLabel($"Account: {meta.AccountId}"));
        }
        if (hasAge)
        {
            int age = meta.KeyAgeDays!.Value;
            int limit = _model.Preferences.AwsKeyExpirationDays;
            int warn = _model.Preferences.AwsKeyWarningDays;
            bool exceeded = age >= limit;
            bool approaching = !exceeded && (limit - age) <= warn;
            string symbol = (exceeded || approaching) ? "\u26a0" : "\u2139";
            items.Add(MakeBigDisabledLabel($"{symbol} Access key age: {age} day{(age == 1 ? string.Empty : "s")}"));
            if (exceeded)
            {
                items.Add(MakeBigDisabledLabel("ROTATION REQUIRED", FontStyle.Bold, Color.FromArgb(255, 149, 0)));
                items.Add(MakeBigDisabledLabel($"(exceeded {limit} days)", FontStyle.Regular, Color.FromArgb(255, 149, 0)));
            }
            else if (approaching)
            {
                items.Add(MakeBigDisabledLabel("Rotation recommended", FontStyle.Bold, Color.Gray));
                items.Add(MakeBigDisabledLabel($"({Math.Max(0, limit - age)} day{((limit - age) == 1 ? string.Empty : "s")} left)", FontStyle.Regular, Color.Gray));
            }
        }

        items.Add(new ToolStripSeparator());
    }

    private static ToolStripMenuItem MakeBigDisabledLabel(string text, FontStyle? style = null, Color? color = null)
    {
        var item = new ToolStripMenuItem(text)
        {
            Enabled = false,
        };
        // Override Enabled rendering so disabled items don't render unreadably gray.
        item.ForeColor = color ?? Color.Black;
        var baseFont = item.Font;
        item.Font = new Font(baseFont.FontFamily, baseFont.Size + 1f, style ?? FontStyle.Regular);
        return item;
    }

    private ToolStripMenuItem BuildSettingsMenu()
    {
        var settings = new ToolStripMenuItem("Settings");

        var openAtLogin = new ToolStripMenuItem("Open at Login")
        {
            CheckOnClick = false,
            Checked = _model.OpenAtLogin,
        };
        openAtLogin.Click += (_, _) => _model.SetOpenAtLogin(!openAtLogin.Checked);
        settings.DropDownItems.Add(openAtLogin);

        settings.DropDownItems.Add(new ToolStripSeparator());

        var sessionMenu = new ToolStripMenuItem("MFA session duration");
        foreach (var seconds in SessionDurationPresets)
        {
            var captured = seconds;
            var item = new ToolStripMenuItem(SessionDurationLabel(seconds))
            {
                Checked = _model.Preferences.SessionDurationSeconds == seconds,
            };
            item.Click += (_, _) => _model.SetSessionDuration(captured);
            sessionMenu.DropDownItems.Add(item);
        }
        settings.DropDownItems.Add(sessionMenu);

        var keyExpirationMenu = new ToolStripMenuItem("Access key max age");
        foreach (var days in KeyExpirationPresets)
        {
            var captured = days;
            var item = new ToolStripMenuItem($"{days} days")
            {
                Checked = _model.Preferences.AwsKeyExpirationDays == days,
            };
            item.Click += (_, _) => _model.SetKeyExpirationDays(captured);
            keyExpirationMenu.DropDownItems.Add(item);
        }
        settings.DropDownItems.Add(keyExpirationMenu);

        var keyWarningMenu = new ToolStripMenuItem("Rotation warning window");
        foreach (var days in KeyWarningPresets)
        {
            var captured = days;
            var item = new ToolStripMenuItem($"{days} days before limit")
            {
                Checked = _model.Preferences.AwsKeyWarningDays == days,
            };
            item.Click += (_, _) => _model.SetKeyWarningDays(captured);
            keyWarningMenu.DropDownItems.Add(item);
        }
        settings.DropDownItems.Add(keyWarningMenu);

        var extraKeyMenu = new ToolStripMenuItem("Extra IAM keys");
        foreach (ExtraIamKeyPolicy p in Enum.GetValues(typeof(ExtraIamKeyPolicy)))
        {
            var captured = p;
            var item = new ToolStripMenuItem(p.MenuTitle())
            {
                Checked = _model.Preferences.ExtraIamKeyPolicy == p,
            };
            item.Click += (_, _) => _model.SetExtraIamKeyPolicy(captured);
            extraKeyMenu.DropDownItems.Add(item);
        }
        settings.DropDownItems.Add(extraKeyMenu);

        settings.DropDownItems.Add(new ToolStripSeparator());
        settings.DropDownItems.Add(BuildNotificationsMenu());
        settings.DropDownItems.Add(new ToolStripSeparator());

        settings.DropDownItems.Add(new ToolStripMenuItem("Edit credentials file", null, (_, _) => _model.EditCredentialsFile()));
        settings.DropDownItems.Add(new ToolStripMenuItem("Open logs folder", null, (_, _) => _model.RevealLogsFolder()));

        settings.DropDownItems.Add(new ToolStripSeparator());

        var about = new ToolStripMenuItem("About");
        // GetName().Version is reliable even in single-file publishes; use the 3-part form.
        var version = typeof(TrayManager).Assembly.GetName().Version?.ToString(3) ?? "0.0.0";
        var aboutLabel = $"{MfaConstants.AppDisplayName} v{version}";
        about.DropDownItems.Add(MakeDisabledLabel(aboutLabel));
        about.DropDownItems.Add(new ToolStripMenuItem("Copy version info", null, (_, _) =>
        {
            try { Clipboard.SetText(aboutLabel); }
            catch (Exception ex) { AppLogger.Warning($"Could not copy version: {ex.Message}"); }
        }));
        settings.DropDownItems.Add(about);

        return settings;
    }

    private static ToolStripMenuItem MakeDisabledLabel(string text) => new(text)
    {
        Enabled = false,
    };

    private ToolStripMenuItem BuildNotificationsMenu()
    {
        var prefs = _model.Preferences;
        var menu = new ToolStripMenuItem("Notifications");

        var enable = new ToolStripMenuItem("Enable expiry banners")
        {
            Checked = prefs.NotificationsEnabled,
            CheckOnClick = false,
        };
        enable.Click += (_, _) => _model.SetNotificationsEnabled(!enable.Checked);
        menu.DropDownItems.Add(enable);

        var leadMenu = new ToolStripMenuItem("Notify before expiration")
        {
            Enabled = prefs.NotificationsEnabled,
        };
        foreach (var minutes in NotificationLeadPresets)
        {
            var captured = minutes;
            var label = $"{minutes} minute{(minutes == 1 ? string.Empty : "s")}";
            var item = new ToolStripMenuItem(label)
            {
                Checked = prefs.NotificationsLeadMinutes == minutes,
            };
            item.Click += (_, _) => _model.SetNotificationsLeadMinutes(captured);
            leadMenu.DropDownItems.Add(item);
        }
        menu.DropDownItems.Add(leadMenu);

        menu.DropDownItems.Add(new ToolStripSeparator());

        var autoSignIn = new ToolStripMenuItem("Auto sign-in when session expires")
        {
            Checked = prefs.AutoSignInOnExpire,
            CheckOnClick = false,
        };
        autoSignIn.Click += (_, _) => _model.SetAutoSignInOnExpire(!autoSignIn.Checked);
        menu.DropDownItems.Add(autoSignIn);

        menu.DropDownItems.Add(new ToolStripSeparator());

        var test = new ToolStripMenuItem("Send test notification")
        {
            Enabled = prefs.NotificationsEnabled,
        };
        test.Click += (_, _) =>
        {
            if (_notifications is null) return;
            var ok = _notifications.DeliverTest();
            if (!ok)
            {
                System.Windows.MessageBox.Show(
                    "Could not deliver the test notification. Open Windows Settings → System → Notifications, " +
                    "find \"AWS MFA Login\", and ensure notifications are allowed.",
                    "Notifications",
                    System.Windows.MessageBoxButton.OK,
                    System.Windows.MessageBoxImage.Warning);
            }
        };
        menu.DropDownItems.Add(test);

        return menu;
    }

    private static string SessionDurationLabel(int seconds)
    {
        var hours = seconds / 3600;
        var minutes = (seconds % 3600) / 60;
        return minutes == 0
            ? $"{hours} hour{(hours == 1 ? string.Empty : "s")}"
            : $"{hours}h {minutes}m";
    }

    private static string Truncate(string s, int max) => s.Length <= max ? s : s.Substring(0, max - 1) + "…";

    public void Dispose()
    {
        _refreshTimer?.Stop();
        _refreshTimer?.Dispose();
        _refreshTimer = null;
        _notifications?.Dispose();
        _notifications = null;
        if (_notifyIcon is not null)
        {
            _notifyIcon.Visible = false;
            // NotifyIcon does not dispose its assigned Icon; release the badge icon we minted.
            var trayIcon = _notifyIcon.Icon;
            _notifyIcon.Icon = null;
            trayIcon?.Dispose();
            _notifyIcon.Dispose();
            _notifyIcon = null;
        }
        _contextMenu?.Dispose();
        _contextMenu = null;
    }
}
