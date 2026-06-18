using System;
using System.Linq;
using System.Text.RegularExpressions;
using System.Windows;
using AWSMFALogin.Sources;
// Both WPF and WinForms expose Key / KeyEventArgs once UseWindowsForms=true; alias to WPF.
using Key = System.Windows.Input.Key;
using KeyEventArgs = System.Windows.Input.KeyEventArgs;
using TextCompositionEventArgs = System.Windows.Input.TextCompositionEventArgs;

namespace AWSMFALogin.Views;

public enum MfaCodeOutcomeKind
{
    Submitted,
    Skipped,
    Cancelled,
}

public sealed record MfaCodeOutcome(MfaCodeOutcomeKind Kind, string? Code = null);

public partial class MfaCodeWindow : Window
{
    private static readonly Regex DigitsOnly = new("^[0-9]+$", RegexOptions.Compiled);

    public MfaCodeOutcome Outcome { get; private set; } = new MfaCodeOutcome(MfaCodeOutcomeKind.Cancelled);

    public MfaCodeWindow(string profileDisplay, string? accountId, int attempt, int maxAttempts, bool allowSkip, int durationSeconds)
    {
        InitializeComponent();
        ProfileLabel.Text = $"Profile: {profileDisplay}";
        // Authenticator apps often show only the AWS account number — surface it next to
        // the profile name so the user can find the right TOTP entry at a glance.
        if (!string.IsNullOrEmpty(accountId))
        {
            AccountLabel.Text = $"Account {accountId}";
            AccountLabel.Visibility = Visibility.Visible;
        }
        if (attempt > 1)
        {
            AttemptLabel.Text = $"Attempt {attempt} of {maxAttempts}";
            AttemptLabel.Visibility = Visibility.Visible;
        }
        var hours = durationSeconds / 3600;
        var minutes = (durationSeconds % 3600) / 60;
        var sessionText = $"Session length: {hours}h {minutes}m.";
        var accountHint = string.IsNullOrEmpty(accountId) ? string.Empty : $" (account {accountId})";
        HintText.Text = allowSkip
            ? $"Open your authenticator app for account \"{profileDisplay}\"{accountHint}. You can skip this profile when signing in to several accounts.\n\n{sessionText}"
            : $"Open your authenticator app for account \"{profileDisplay}\"{accountHint}.\n\n{sessionText}";
        SkipButton.Visibility = allowSkip ? Visibility.Visible : Visibility.Collapsed;
        Loaded += (_, _) => CodeBox.Focus();
    }

    private void CodeBox_PreviewTextInput(object sender, TextCompositionEventArgs e)
    {
        if (!DigitsOnly.IsMatch(e.Text))
        {
            e.Handled = true;
        }
    }

    private void CodeBox_TextChanged(object sender, System.Windows.Controls.TextChangedEventArgs e)
    {
        var filtered = new string(CodeBox.Text.Where(char.IsDigit).Take(MfaConstants.MfaTokenLength).ToArray());
        if (filtered != CodeBox.Text)
        {
            var caret = CodeBox.CaretIndex;
            CodeBox.Text = filtered;
            CodeBox.CaretIndex = Math.Min(caret, filtered.Length);
        }
        ContinueButton.IsEnabled = CodeBox.Text.Length == MfaConstants.MfaTokenLength;
    }

    private void CodeBox_KeyDown(object sender, KeyEventArgs e)
    {
        if (e.Key == Key.Enter && ContinueButton.IsEnabled)
        {
            SubmitIfPossible();
        }
    }

    private void ContinueButton_Click(object sender, RoutedEventArgs e) => SubmitIfPossible();

    private void SkipButton_Click(object sender, RoutedEventArgs e)
    {
        Outcome = new MfaCodeOutcome(MfaCodeOutcomeKind.Skipped);
        DialogResult = true;
        Close();
    }

    private void CancelButton_Click(object sender, RoutedEventArgs e)
    {
        Outcome = new MfaCodeOutcome(MfaCodeOutcomeKind.Cancelled);
        DialogResult = false;
        Close();
    }

    private void SubmitIfPossible()
    {
        if (CodeBox.Text.Length != MfaConstants.MfaTokenLength) return;
        Outcome = new MfaCodeOutcome(MfaCodeOutcomeKind.Submitted, CodeBox.Text);
        DialogResult = true;
        Close();
    }
}
