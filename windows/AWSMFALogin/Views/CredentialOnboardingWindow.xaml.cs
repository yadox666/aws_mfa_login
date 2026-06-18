using System;
using System.Collections.Generic;
using System.Collections.ObjectModel;
using System.IO;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using System.Windows.Threading;
using AWSMFALogin.Sources;
// Both WPF (System.Windows.Media) and WinForms (System.Drawing) expose Brush / Color
// once UseWindowsForms=true; alias to the WPF types used for XAML binding.
using Brush = System.Windows.Media.Brush;
using SolidColorBrush = System.Windows.Media.SolidColorBrush;
using Color = System.Windows.Media.Color;

namespace AWSMFALogin.Views;

/// <summary>
/// Guided credential setup window — the Windows counterpart of the macOS
/// <c>CredentialOnboardingPanel</c>. The user pastes the <c>~/.aws/credentials</c>
/// block they received; we validate every field with regex, auto-discover the
/// <c>aws_mfa_device</c> ARN via <c>IAM:ListMFADevices</c>, let them pick when several
/// virtual devices exist, then merge the result into <c>~/.aws/credentials</c>.
/// No secrets are ever logged.
/// </summary>
public partial class CredentialOnboardingWindow : Window
{
    private readonly Action _onOpenFileInstead;
    private readonly DispatcherTimer _debounce;
    private readonly ObservableCollection<OnboardingRowViewModel> _rows = new();
    private CancellationTokenSource? _validationCts;
    private List<OnboardingProfileResult> _results = new();
    private bool _isValidating;

    /// <summary>True once the user successfully saved — lets the controller distinguish
    /// a save from a plain dismissal.</summary>
    public bool Saved { get; private set; }

    public CredentialOnboardingWindow(Action onOpenFileInstead)
    {
        InitializeComponent();
        _onOpenFileInstead = onOpenFileInstead;
        ProfilesList.ItemsSource = _rows;

        _debounce = new DispatcherTimer { Interval = TimeSpan.FromMilliseconds(600) };
        _debounce.Tick += (_, _) =>
        {
            _debounce.Stop();
            _ = RunValidationAsync();
        };

        Loaded += (_, _) => PasteBox.Focus();
        Closed += (_, _) =>
        {
            _validationCts?.Cancel();
            _debounce.Stop();
        };
    }

    private void PasteBox_TextChanged(object sender, TextChangedEventArgs e)
    {
        _debounce.Stop();
        _debounce.Start();
    }

    private async Task RunValidationAsync()
    {
        _validationCts?.Cancel();
        var cts = new CancellationTokenSource();
        _validationCts = cts;
        var token = cts.Token;

        var text = PasteBox.Text;
        var validation = CredentialOnboardingValidator.Validate(text);
        _results = validation.Profiles;

        if (!string.IsNullOrEmpty(validation.ParseError))
        {
            ParseErrorText.Text = validation.ParseError;
            ParseErrorBanner.Visibility = Visibility.Visible;
        }
        else
        {
            ParseErrorBanner.Visibility = Visibility.Collapsed;
        }

        RebuildRows();
        UpdateSaveState();

        // Auto-discover aws_mfa_device for structurally-valid profiles that lack it.
        var parsed = AwsIniFile.Parse(text);
        var needsLookup = _results
            .Where(p => p.FieldErrors.Count == 0 && p.Mfa.Kind == OnboardingMfaStateKind.Loading)
            .ToList();

        if (needsLookup.Count == 0)
        {
            SetValidating(false);
            return;
        }

        SetValidating(true);
        var lookups = needsLookup.Select(async profile =>
        {
            var keys = parsed.MergedKeys(profile.Id);
            var secret = (keys.TryGetValue("aws_secret_access_key", out var s) ? s : string.Empty).Trim();
            var state = await DiscoverMfaAsync(profile.AccessKeyId, secret).ConfigureAwait(true);
            return (profile, state);
        }).ToList();

        foreach (var lookup in lookups)
        {
            var (profile, state) = await lookup.ConfigureAwait(true);
            if (token.IsCancellationRequested) return;
            profile.Mfa = state;
        }

        if (token.IsCancellationRequested) return;
        RebuildRows();
        UpdateSaveState();
        SetValidating(false);
    }

    private static async Task<OnboardingMfaState> DiscoverMfaAsync(string accessKeyId, string secret)
    {
        try
        {
            var all = await AwsCloudCalls.ListMfaDevicesForCallerAsync(accessKeyId, secret).ConfigureAwait(true);
            var virtualArns = all.Where(CredentialRegex.IsMfaArn).ToList();
            if (virtualArns.Count == 1)
            {
                return OnboardingMfaState.Discovered(virtualArns[0]);
            }
            if (virtualArns.Count > 1)
            {
                return OnboardingMfaState.Ambiguous(virtualArns);
            }
            if (all.Count == 0)
            {
                return OnboardingMfaState.MissingReason(
                    "No MFA device found for this account. Enable a virtual MFA authenticator app in the AWS Console first.");
            }
            return OnboardingMfaState.MissingReason(
                "No virtual MFA device found. This app requires an authenticator-app MFA device (arn:aws:iam::…:mfa/…). Hardware security keys are not supported.");
        }
        catch (AwsCloudCalls.ListMfaDevicesException ex) when (ex.IsAccessDenied)
        {
            return OnboardingMfaState.MissingReason(
                "AWS denied the MFA device lookup. Add aws_mfa_device = arn:aws:iam::…:mfa/… manually to the block above.");
        }
        catch (Exception ex)
        {
            return OnboardingMfaState.MissingReason($"Could not connect to AWS: {ex.Message}");
        }
    }

    private void RebuildRows()
    {
        _rows.Clear();
        foreach (var result in _results)
        {
            _rows.Add(new OnboardingRowViewModel(result));
        }
        ProfilesHeader.Visibility = _results.Count > 0 ? Visibility.Visible : Visibility.Collapsed;
    }

    private void UpdateSaveState()
    {
        SaveButton.IsEnabled = _results.Count > 0 && _results.All(p => p.IsReady) && !_isValidating;
    }

    private void SetValidating(bool validating)
    {
        _isValidating = validating;
        ValidatingIndicator.Visibility = validating ? Visibility.Visible : Visibility.Collapsed;
        UpdateSaveState();
    }

    private void ChooseDevice_Click(object sender, RoutedEventArgs e)
    {
        if (sender is not FrameworkElement { DataContext: OnboardingRowViewModel vm }) return;
        var result = _results.FirstOrDefault(r => r.Id == vm.Id);
        if (result?.Mfa is not { Kind: OnboardingMfaStateKind.Ambiguous, Devices: { } devices }) return;

        var picker = new MfaDevicePickerWindow(ProfileNaming.DisplayName(result.Id), devices) { Owner = this };
        if (picker.ShowDialog() == true && !string.IsNullOrEmpty(picker.SelectedSerial))
        {
            result.Mfa = OnboardingMfaState.Present(picker.SelectedSerial!);
            RebuildRows();
            UpdateSaveState();
        }
    }

    private void OpenFileInstead_Click(object sender, RoutedEventArgs e)
    {
        _onOpenFileInstead();
        Close();
    }

    private void SaveButton_Click(object sender, RoutedEventArgs e)
    {
        try
        {
            SaveToCredentialsFile();
            SaveErrorBanner.Visibility = Visibility.Collapsed;
            Saved = true;
            Close();
        }
        catch (Exception ex)
        {
            SaveErrorText.Text = $"Could not write credentials file: {ex.Message}";
            SaveErrorBanner.Visibility = Visibility.Visible;
            AppLogger.Warning($"Onboarding save failed: {ex.Message}");
        }
    }

    /// <summary>
    /// Merge each ready profile into <c>~/.aws/credentials</c>, always writing
    /// <c>aws_mfa_device</c> (and stripping any legacy <c>mfa_serial</c> the user pasted).
    /// </summary>
    private void SaveToCredentialsFile()
    {
        var existing = File.Exists(MfaConstants.AwsCredentialsPath)
            ? AwsIniFile.Load(MfaConstants.AwsCredentialsPath)
            : new AwsIniFile();

        var parsed = AwsIniFile.Parse(PasteBox.Text);

        foreach (var profile in _results)
        {
            if (!profile.IsReady) continue;
            var keys = parsed.MergedKeys(profile.Id);
            keys.Remove("mfa_serial");
            if (profile.MfaDeviceArn is string arn)
            {
                keys["aws_mfa_device"] = arn;
            }
            existing.SetSection(profile.Id, keys);
        }

        existing.SaveAtomic(MfaConstants.AwsCredentialsPath);
        AppLogger.Info("Onboarding: wrote credentials for "
            + string.Join(", ", _results.Where(p => p.IsReady).Select(p => p.Id)));
    }
}

/// <summary>Immutable presentation model for one profile row in the onboarding list.</summary>
internal sealed class OnboardingRowViewModel
{
    private static Brush Brush(byte a, byte r, byte g, byte b)
    {
        var brush = new SolidColorBrush(Color.FromArgb(a, r, g, b));
        brush.Freeze();
        return brush;
    }

    private static readonly Brush Red = Brush(255, 209, 52, 56);
    private static readonly Brush Green = Brush(255, 16, 124, 16);
    private static readonly Brush Blue = Brush(255, 0, 120, 212);
    private static readonly Brush Orange = Brush(255, 179, 104, 0);
    private static readonly Brush Gray = Brush(255, 96, 96, 96);

    public string Id { get; }
    public string Header { get; }
    public string KeyHint { get; }
    public IReadOnlyList<string> FieldErrors { get; }
    public string IconGlyph { get; }
    public Brush IconColor { get; }
    public string MfaStatusText { get; }
    public Brush MfaStatusColor { get; }
    public Visibility MfaStatusVisibility { get; }
    public Visibility ChooseDeviceVisibility { get; }
    public Brush RowBackground { get; }
    public Brush RowBorder { get; }

    public OnboardingRowViewModel(OnboardingProfileResult r)
    {
        Id = r.Id;
        Header = $"[{r.Id}]";
        KeyHint = r.AccessKeyId == "—"
            ? string.Empty
            : $"Key: {r.AccessKeyId.Substring(0, Math.Min(8, r.AccessKeyId.Length))}…";
        FieldErrors = r.FieldErrors;

        var hasErrors = r.FieldErrors.Count > 0;
        MfaStatusVisibility = hasErrors ? Visibility.Collapsed : Visibility.Visible;
        ChooseDeviceVisibility = (!hasErrors && r.Mfa.Kind == OnboardingMfaStateKind.Ambiguous)
            ? Visibility.Visible
            : Visibility.Collapsed;

        if (hasErrors)
        {
            IconGlyph = "✕";
            IconColor = Red;
            MfaStatusText = string.Empty;
            MfaStatusColor = Red;
            RowBackground = Brush(13, 209, 52, 56);
            RowBorder = Brush(51, 209, 52, 56);
            return;
        }

        switch (r.Mfa.Kind)
        {
            case OnboardingMfaStateKind.Present:
                IconGlyph = "✓";
                IconColor = Green;
                MfaStatusText = $"aws_mfa_device: {r.Mfa.Arn}";
                MfaStatusColor = Gray;
                RowBackground = Brush(13, 16, 124, 16);
                RowBorder = Brush(51, 16, 124, 16);
                break;
            case OnboardingMfaStateKind.Discovered:
                IconGlyph = "✦";
                IconColor = Blue;
                MfaStatusText = $"Virtual MFA device auto-discovered via AWS\n{r.Mfa.Arn}";
                MfaStatusColor = Blue;
                RowBackground = Brush(13, 16, 124, 16);
                RowBorder = Brush(51, 16, 124, 16);
                break;
            case OnboardingMfaStateKind.Ambiguous:
                IconGlyph = "?";
                IconColor = Orange;
                MfaStatusText = $"{r.Mfa.Devices?.Count ?? 0} virtual MFA devices found — press \"Choose device…\" to select one.";
                MfaStatusColor = Orange;
                RowBackground = Brush(13, 255, 149, 0);
                RowBorder = Brush(51, 255, 149, 0);
                break;
            case OnboardingMfaStateKind.Missing:
                IconGlyph = "!";
                IconColor = Red;
                MfaStatusText = r.Mfa.Reason ?? "MFA device unavailable.";
                MfaStatusColor = Red;
                RowBackground = Brush(13, 209, 52, 56);
                RowBorder = Brush(51, 209, 52, 56);
                break;
            default: // Loading
                IconGlyph = "…";
                IconColor = Gray;
                MfaStatusText = "Looking up virtual MFA devices in AWS…";
                MfaStatusColor = Gray;
                RowBackground = Brush(255, 247, 247, 247);
                RowBorder = Brush(255, 224, 224, 224);
                break;
        }
    }
}

/// <summary>
/// Single-instance presenter for <see cref="CredentialOnboardingWindow"/>. Mirrors the
/// macOS <c>CredentialOnboardingController</c>: while a window is already open, further
/// requests just bring it to the front instead of stacking duplicates.
/// </summary>
internal static class CredentialOnboardingController
{
    private static CredentialOnboardingWindow? _current;

    public static bool IsOpen => _current is not null;

    public static void Show(Action onSaved, Action onOpenFileInstead, Action onDismissedWithoutSaving)
    {
        if (_current is not null)
        {
            _current.Activate();
            return;
        }

        var window = new CredentialOnboardingWindow(onOpenFileInstead);
        _current = window;
        window.Closed += (_, _) =>
        {
            _current = null;
            if (window.Saved) onSaved();
            else onDismissedWithoutSaving();
        };
        window.Show();
        window.Activate();
    }
}
