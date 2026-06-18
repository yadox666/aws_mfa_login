using System;
using System.Threading.Tasks;
using System.Windows;
using AWSMFALogin.Views;
using Application = System.Windows.Application;
using MessageBox = System.Windows.MessageBox;
using MessageBoxButton = System.Windows.MessageBoxButton;
using MessageBoxImage = System.Windows.MessageBoxImage;

namespace AWSMFALogin.Sources;

/// <summary>
/// Centralised UI marshalling for prompts shown by the orchestrator. All methods are safe to call
/// from a background task: they hop to the UI dispatcher to show the WPF window and back.
/// </summary>
internal static class UiPrompts
{
    /// <summary>The currently displayed prompt window (non-null only while a dialog is on screen).
    /// Used by <see cref="BringActivePromptToFront"/> to re-foreground the dialog when the user
    /// clicks the tray icon and finds it buried under another window — even though every dialog
    /// XAML sets <c>Topmost="True"</c>, Windows can still leave the dialog behind a focused full-
    /// screen app or a window that was promoted to topmost after ours.</summary>
    private static Window? _activePrompt;

    /// <summary>Re-activate the active MFA / ARN / picker / confirm dialog, if any. Idempotent and
    /// safe to call from any thread — marshals onto the WPF dispatcher.</summary>
    public static void BringActivePromptToFront()
    {
        var dispatcher = Application.Current?.Dispatcher;
        if (dispatcher is null) return;
        if (!dispatcher.CheckAccess())
        {
            dispatcher.BeginInvoke(new Action(BringActivePromptToFront));
            return;
        }
        var w = _activePrompt;
        if (w is null) return;
        try
        {
            if (w.WindowState == WindowState.Minimized) w.WindowState = WindowState.Normal;
            // Toggle Topmost to nudge the WindowManager: just calling Activate() can be ignored
            // when another foreground window holds the activation lock.
            w.Topmost = false;
            w.Topmost = true;
            w.Activate();
            w.Focus();
        }
        catch (Exception ex)
        {
            AppLogger.Warning($"BringActivePromptToFront failed: {ex.Message}");
        }
    }

    public static Task<MfaCodeOutcome> PromptForMfaCodeAsync(
        string profileDisplay, string? accountId, int attempt, int maxAttempts, bool allowSkip, int durationSeconds)
    {
        return RunOnUi(() =>
        {
            var window = new MfaCodeWindow(profileDisplay, accountId, attempt, maxAttempts, allowSkip, durationSeconds);
            return ShowAsActivePrompt(window, () => window.Outcome);
        });
    }

    /// <summary>
    /// Open the manual MFA-ARN prompt. Pass a non-empty <paramref name="hint"/> to
    /// override the default body text — useful when auto-discovery failed and we want
    /// to explain why the user is being asked to paste the ARN this once.
    /// </summary>
    public static Task<string?> PromptForMfaArnAsync(string profileDisplay, string? hint = null)
    {
        return RunOnUi(() =>
        {
            var window = new MfaArnWindow(profileDisplay, hint);
            return ShowAsActivePrompt(window, () => window.DialogResult == true ? window.Arn : null);
        });
    }

    /// <summary>
    /// Multi-device picker shown when <c>IAM:ListMFADevices</c> returns more than one
    /// device. Returns the chosen serial or <c>null</c> when the user cancels.
    /// </summary>
    public static Task<string?> PromptForMfaDeviceChoiceAsync(string profileDisplay, System.Collections.Generic.IEnumerable<string> devices)
    {
        return RunOnUi(() =>
        {
            var window = new MfaDevicePickerWindow(profileDisplay, devices);
            return ShowAsActivePrompt(window, () => window.DialogResult == true ? window.SelectedSerial : null);
        });
    }

    public static Task<ExtraKeyChoice> PromptExtraKeyActionAsync(string keyId, string statusLabel, bool isDeactivated)
    {
        return RunOnUi(() =>
        {
            var window = new ExtraKeyActionWindow(keyId, statusLabel, isDeactivated);
            return ShowAsActivePrompt(window, () => window.Choice);
        });
    }

    /// <summary>
    /// Show <paramref name="window"/> modally while keeping it registered as the active prompt
    /// so <see cref="BringActivePromptToFront"/> can find it. Always clears the slot in finally
    /// to avoid dangling references when the dialog is dismissed.
    /// </summary>
    private static T ShowAsActivePrompt<T>(Window window, Func<T> resultSelector)
    {
        // Save / restore semantics so nested prompts (rare, but possible for confirmation flows)
        // don't leave the outer prompt unreachable when the inner one closes.
        var previous = _activePrompt;
        _activePrompt = window;
        try
        {
            window.ShowDialog();
            return resultSelector();
        }
        finally
        {
            _activePrompt = previous;
        }
    }

    public static Task ShowInformativeAsync(string title, string message)
    {
        return RunOnUi(() =>
        {
            MessageBox.Show(message, title, MessageBoxButton.OK, MessageBoxImage.Information);
            return true;
        });
    }

    public static Task<bool> ConfirmDangerAsync(string title, string message, string confirmButton, string cancelButton = "Cancel")
    {
        return RunOnUi(() =>
        {
            var window = new ConfirmWindow(title, message, confirmButton, cancelButton);
            window.ShowDialog();
            return window.Confirmed;
        });
    }

    private static Task<T> RunOnUi<T>(System.Func<T> body)
    {
        var app = Application.Current;
        if (app is null)
        {
            return Task.FromResult(body());
        }
        var dispatcher = app.Dispatcher;
        if (dispatcher.CheckAccess())
        {
            return Task.FromResult(body());
        }
        var tcs = new TaskCompletionSource<T>(TaskCreationOptions.RunContinuationsAsynchronously);
        dispatcher.BeginInvoke(new System.Action(() =>
        {
            try { tcs.SetResult(body()); }
            catch (System.Exception ex) { tcs.SetException(ex); }
        }));
        return tcs.Task;
    }
}
