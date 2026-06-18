using System;
using System.Collections.Generic;
using System.Globalization;
using System.Windows.Forms;
using Application = System.Windows.Application;

namespace AWSMFALogin.Sources;

/// <summary>
/// Wraps <see cref="NotifyIcon.ShowBalloonTip(int)"/> so the rest of the app can fire toast
/// banners without worrying about deduplication or loss of click context. On Windows 10 / 11
/// balloon tips are rendered as Action Center toast notifications automatically.
///
/// Click context is delivered via <see cref="SignInRequested"/>: when the user clicks the
/// most-recently-shown balloon, this service raises that event with the long-term profile
/// name embedded with the notification, and the model triggers a forced sign-in.
/// </summary>
internal sealed class UserNotificationsService : IDisposable
{
    private readonly NotifyIcon _icon;
    private readonly AppModel _model;
    /// <summary>Long-term profile name attached to the most recent balloon (null = test / no action).</summary>
    private string? _pendingLongTerm;

    /// <summary>Raised when the user clicks the toast / balloon body.</summary>
    public event Action<string>? SignInRequested;

    public UserNotificationsService(NotifyIcon icon, AppModel model)
    {
        _icon = icon;
        _model = model;
        _icon.BalloonTipClicked += OnBalloonClicked;
    }

    public void NotifySessionExpiringSoon(string longTerm, string profile, DateTime expirationUtc, int minutesLeft)
    {
        if (!_model.Preferences.NotificationsEnabled) return;
        var key = DedupKey("expiringSoon", profile, expirationUtc);
        if (_model.IsNotificationDelivered(key)) return;
        Show(
            title: "AWS session expiring soon",
            body: $"{profile}: about {minutesLeft} minute{(minutesLeft == 1 ? string.Empty : "s")} left. Click to sign in.",
            longTerm: longTerm);
        _model.MarkNotificationDelivered(key);
    }

    public void NotifySessionExpired(string longTerm, string profile, DateTime expirationUtc)
    {
        if (!_model.Preferences.NotificationsEnabled) return;
        var key = DedupKey("expired", profile, expirationUtc);
        if (_model.IsNotificationDelivered(key)) return;
        Show(
            title: "AWS session expired",
            body: $"{profile}: MFA session has expired. Click to sign in.",
            longTerm: longTerm);
        _model.MarkNotificationDelivered(key);
    }

    public void NotifyRotationRequired(string longTerm, string profile, int ageDays, int limitDays)
    {
        if (!_model.Preferences.NotificationsEnabled) return;
        if (_model.IsRotationNoticeFresh(profile)) return;
        Show(
            title: "AWS access key rotation required",
            body: $"{profile}: key is {ageDays} day{(ageDays == 1 ? string.Empty : "s")} old (limit {limitDays}). Click to sign in and rotate.",
            longTerm: longTerm);
        _model.RecordRotationNotice(profile);
    }

    /// <summary>
    /// Fire a one-off informational toast. No sign-in action is attached (no longTerm),
    /// so clicking the body just dismisses it. Useful for confirmations that don't fit
    /// any of the session/rotation flows (e.g. "Opened AWS Console for X").
    /// </summary>
    public void NotifyInfo(string title, string body)
    {
        if (!_model.Preferences.NotificationsEnabled) return;
        try
        {
            Show(title: title, body: body, longTerm: null);
        }
        catch (Exception ex)
        {
            AppLogger.Warning($"Notifications: NotifyInfo failed: {ex.Message}");
        }
    }

    /// <summary>
    /// Always-fires test toast. Bypasses dedup so each click of "Send test notification" produces a banner.
    /// Returns false if Windows reports the notification was rejected (rare; usually still works even when
    /// users have notifications disabled — Windows will simply suppress the toast silently).
    /// </summary>
    public bool DeliverTest()
    {
        try
        {
            Show(
                title: "AWS MFA Login — test notification",
                body: "If you can read this, banners are working. Click to verify the action handler.",
                longTerm: null);
            return true;
        }
        catch (Exception ex)
        {
            AppLogger.Warning($"Notifications: deliver test failed: {ex.Message}");
            return false;
        }
    }

    private void Show(string title, string body, string? longTerm)
    {
        _pendingLongTerm = longTerm;
        try
        {
            _icon.BalloonTipTitle = title;
            _icon.BalloonTipText = body;
            _icon.BalloonTipIcon = ToolTipIcon.Info;
            _icon.ShowBalloonTip(8000);
        }
        catch (Exception ex)
        {
            AppLogger.Warning($"Notifications: ShowBalloonTip failed: {ex.Message}");
        }
    }

    private void OnBalloonClicked(object? sender, EventArgs e)
    {
        var longTerm = _pendingLongTerm;
        _pendingLongTerm = null;
        if (string.IsNullOrEmpty(longTerm)) return;
        var dispatcher = Application.Current?.Dispatcher;
        if (dispatcher is null || dispatcher.CheckAccess())
        {
            SignInRequested?.Invoke(longTerm);
        }
        else
        {
            dispatcher.BeginInvoke(new Action(() => SignInRequested?.Invoke(longTerm)));
        }
    }

    private static string DedupKey(string kind, string profile, DateTime expirationUtc)
    {
        var epoch = (long)(expirationUtc.ToUniversalTime() - new DateTime(1970, 1, 1, 0, 0, 0, DateTimeKind.Utc)).TotalSeconds;
        return string.Create(CultureInfo.InvariantCulture, $"{kind}#{profile}#{epoch}");
    }

    public void Dispose()
    {
        _icon.BalloonTipClicked -= OnBalloonClicked;
    }
}
