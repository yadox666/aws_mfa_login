using System;
using System.Windows;
using System.Windows.Controls;

namespace AWSMFALogin.Views;

/// <summary>
/// Modal confirmation for a destructive profile delete. Mirrors the macOS
/// <c>DeleteConfirmationSheet</c>: the delete button stays disabled until the user types
/// <c>DELETE</c> verbatim, so an accidental Enter can't wipe a profile.
/// </summary>
public partial class DeleteProfileConfirmWindow : Window
{
    private const string ConfirmWord = "DELETE";

    public DeleteProfileConfirmWindow(string profileDisplayName)
    {
        InitializeComponent();
        TitleText.Text = $"Delete profile \"{profileDisplayName}\"?";
        Loaded += (_, _) => ConfirmBox.Focus();
    }

    private void ConfirmBox_TextChanged(object sender, TextChangedEventArgs e)
    {
        ConfirmButton.IsEnabled = string.Equals(ConfirmBox.Text.Trim(), ConfirmWord, StringComparison.Ordinal);
    }

    private void ConfirmButton_Click(object sender, RoutedEventArgs e)
    {
        if (!string.Equals(ConfirmBox.Text.Trim(), ConfirmWord, StringComparison.Ordinal)) return;
        DialogResult = true;
        Close();
    }

    private void CancelButton_Click(object sender, RoutedEventArgs e)
    {
        DialogResult = false;
        Close();
    }
}
