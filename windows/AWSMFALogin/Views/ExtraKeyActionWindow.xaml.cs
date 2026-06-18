using System.Windows;

namespace AWSMFALogin.Views;

public enum ExtraKeyChoice
{
    Skip,
    Deactivate,
    Delete,
}

public partial class ExtraKeyActionWindow : Window
{
    public ExtraKeyChoice Choice { get; private set; } = ExtraKeyChoice.Skip;

    public ExtraKeyActionWindow(string keyId, string statusLabel, bool isDeactivated = false)
    {
        InitializeComponent();
        var help = isDeactivated
            ? "This key is already deactivated — it can be permanently deleted or skipped."
            : "Deactivate stops its use; delete removes it permanently.";
        MessageText.Text = $"Key {keyId}\nStatus: {statusLabel}\n\n{help}";

        // Hide "Deactivate" when the key is already inactive — it would be a no-op.
        if (isDeactivated)
        {
            DeactivateButton.Visibility = Visibility.Collapsed;
        }
    }

    private void DeactivateButton_Click(object sender, RoutedEventArgs e)
    {
        Choice = ExtraKeyChoice.Deactivate;
        DialogResult = true;
        Close();
    }

    private void DeleteButton_Click(object sender, RoutedEventArgs e)
    {
        Choice = ExtraKeyChoice.Delete;
        DialogResult = true;
        Close();
    }

    private void SkipButton_Click(object sender, RoutedEventArgs e)
    {
        Choice = ExtraKeyChoice.Skip;
        DialogResult = false;
        Close();
    }
}
