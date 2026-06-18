using System.Collections.Generic;
using System.Windows;

namespace AWSMFALogin.Views;

public partial class MfaDevicePickerWindow : Window
{
    /// <summary>The serial chosen by the user, or <c>null</c> if cancelled.</summary>
    public string? SelectedSerial { get; private set; }

    public MfaDevicePickerWindow(string profileDisplay, IEnumerable<string> devices)
    {
        InitializeComponent();
        HintText.Text =
            $"Profile \"{profileDisplay}\" has multiple MFA devices. " +
            "Pick the one you want to use.";
        foreach (var d in devices)
        {
            DevicesList.Items.Add(d);
        }
        if (DevicesList.Items.Count > 0)
        {
            DevicesList.SelectedIndex = 0;
        }
        Loaded += (_, _) => DevicesList.Focus();
    }

    private void DevicesList_SelectionChanged(object sender, System.Windows.Controls.SelectionChangedEventArgs e)
    {
        ContinueButton.IsEnabled = DevicesList.SelectedItem is not null;
    }

    private void DevicesList_MouseDoubleClick(object sender, System.Windows.Input.MouseButtonEventArgs e)
    {
        if (DevicesList.SelectedItem is not null) Submit();
    }

    private void ContinueButton_Click(object sender, RoutedEventArgs e) => Submit();

    private void CancelButton_Click(object sender, RoutedEventArgs e)
    {
        SelectedSerial = null;
        DialogResult = false;
        Close();
    }

    private void Submit()
    {
        SelectedSerial = DevicesList.SelectedItem as string;
        DialogResult = SelectedSerial is not null;
        Close();
    }
}
