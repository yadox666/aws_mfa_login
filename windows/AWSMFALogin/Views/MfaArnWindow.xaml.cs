using System.Windows;
using Key = System.Windows.Input.Key;
using KeyEventArgs = System.Windows.Input.KeyEventArgs;

namespace AWSMFALogin.Views;

public partial class MfaArnWindow : Window
{
    public string? Arn { get; private set; }

    public MfaArnWindow(string profileDisplay, string? hint = null)
    {
        InitializeComponent();
        ArnBox.Text = string.Empty;
        // When auto-discovery failed (typically AccessDenied on iam:ListMFADevices),
        // the orchestrator passes a context-specific hint. Otherwise we use the
        // generic "no MFA device on disk" body.
        HintText.Text = !string.IsNullOrEmpty(hint)
            ? hint + "\n\nExample: arn:aws:iam::123456789012:mfa/username"
            : $"No MFA device was found in ~/.aws/config or ~/.aws/credentials for {profileDisplay}. " +
              "Paste the device ARN from IAM (Console → Security credentials → MFA).\n\n" +
              "Example: arn:aws:iam::123456789012:mfa/username";
        Loaded += (_, _) => ArnBox.Focus();
    }

    private void ArnBox_TextChanged(object sender, System.Windows.Controls.TextChangedEventArgs e)
    {
        ContinueButton.IsEnabled = !string.IsNullOrWhiteSpace(ArnBox.Text);
    }

    private void ArnBox_KeyDown(object sender, KeyEventArgs e)
    {
        if (e.Key == Key.Enter && ContinueButton.IsEnabled)
        {
            Submit();
        }
    }

    private void ContinueButton_Click(object sender, RoutedEventArgs e) => Submit();

    private void CancelButton_Click(object sender, RoutedEventArgs e)
    {
        Arn = null;
        DialogResult = false;
        Close();
    }

    private void Submit()
    {
        Arn = ArnBox.Text.Trim();
        DialogResult = true;
        Close();
    }
}
