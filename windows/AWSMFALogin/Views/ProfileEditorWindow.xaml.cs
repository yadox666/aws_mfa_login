using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using System.Windows.Threading;
using AWSMFALogin.Sources;
using Brush = System.Windows.Media.Brush;
using SolidColorBrush = System.Windows.Media.SolidColorBrush;
using Color = System.Windows.Media.Color;
using Clipboard = System.Windows.Clipboard;

namespace AWSMFALogin.Views;

/// <summary>
/// Structured editor for a single AWS profile — the Windows counterpart of the macOS
/// <c>ProfileEditorPanel</c>. Adds, edits, or deletes a <c>[name-long-term]</c> section in
/// <c>~/.aws/credentials</c> while reusing the exact same field checks
/// (<see cref="CredentialFieldValidation"/>) and MFA auto-discovery as first-run onboarding.
/// A top selector switches between "add new" and each existing profile (shown without the
/// <c>-long-term</c> suffix). No secrets are ever logged.
/// </summary>
public partial class ProfileEditorWindow : Window
{
    /// <summary>One entry in the profile selector. <see cref="LongTerm"/> is <c>null</c> for "add new".</summary>
    private sealed class SelectorItem
    {
        public required string Label { get; init; }
        public string? LongTerm { get; init; }
        public override string ToString() => Label;
    }

    private enum MfaKind { Idle, Present, Discovered, Ambiguous, Missing, Loading }

    private readonly Action _onProfilesChanged;
    private readonly DispatcherTimer _debounce;
    private CancellationTokenSource? _discoveryCts;

    private List<string> _existingLongTerms = new();
    private bool _suppressEvents;
    private bool _syncingSecret;
    private bool _busy;

    // Non-gated validation results (drive canSave). The visible error rows are gated on
    // "field has content" so a fresh new-profile form isn't covered in red immediately.
    private string? _nameError;
    private string? _accessError;
    private string? _secretError;

    private MfaKind _mfaKind = MfaKind.Idle;
    private string? _mfaArn;
    private IReadOnlyList<string> _mfaDevices = Array.Empty<string>();
    private string? _mfaReason;

    // MARK: brushes
    private static Brush MakeBrush(byte r, byte g, byte b)
    {
        var brush = new SolidColorBrush(Color.FromRgb(r, g, b));
        brush.Freeze();
        return brush;
    }

    private static readonly Brush Red = MakeBrush(209, 52, 56);
    private static readonly Brush Green = MakeBrush(16, 124, 16);
    private static readonly Brush Blue = MakeBrush(0, 120, 212);
    private static readonly Brush Orange = MakeBrush(179, 104, 0);
    private static readonly Brush Gray = MakeBrush(96, 96, 96);

    private static readonly Brush NeutralBg = MakeBrush(247, 247, 247);
    private static readonly Brush NeutralBorder = MakeBrush(224, 224, 224);
    private static readonly Brush GreenBg = MakeBrush(234, 246, 234);
    private static readonly Brush GreenBorder = MakeBrush(183, 223, 183);
    private static readonly Brush OrangeBg = MakeBrush(255, 244, 224);
    private static readonly Brush OrangeBorder = MakeBrush(240, 200, 140);
    private static readonly Brush RedBg = MakeBrush(253, 236, 234);
    private static readonly Brush RedBorder = MakeBrush(240, 180, 177);

    public ProfileEditorWindow(Action onProfilesChanged)
    {
        InitializeComponent();
        _onProfilesChanged = onProfilesChanged;

        _debounce = new DispatcherTimer { Interval = TimeSpan.FromMilliseconds(350) };
        _debounce.Tick += (_, _) =>
        {
            _debounce.Stop();
            RunValidation();
        };

        Closed += (_, _) =>
        {
            _discoveryCts?.Cancel();
            _debounce.Stop();
        };

        ReloadProfiles(null);
    }

    // MARK: - Selector / loading

    /// <summary>
    /// Re-read the credentials file and refresh the selector. Keeps the current selection
    /// when possible; otherwise falls back to <paramref name="preferredLongTerm"/> (or "new").
    /// </summary>
    public void ReloadProfiles(string? preferredLongTerm)
    {
        var current = CurrentLongTerm;
        var cred = LoadCredentialsSafe();
        _existingLongTerms = AwsCredentialLogic.LongTermProfiles(cred);

        var items = new List<SelectorItem>
        {
            new() { Label = "➕ Add new profile…", LongTerm = null },
        };
        foreach (var lt in _existingLongTerms)
        {
            items.Add(new SelectorItem { Label = ProfileNaming.DisplayName(lt), LongTerm = lt });
        }

        var desired = preferredLongTerm ?? current;
        SelectorItem selected = items[0];
        if (desired is not null)
        {
            selected = items.FirstOrDefault(i => i.LongTerm == desired) ?? items[0];
        }

        _suppressEvents = true;
        ProfileSelector.ItemsSource = items;
        ProfileSelector.SelectedItem = selected;
        _suppressEvents = false;

        LoadSelection();
    }

    private string? CurrentLongTerm => (ProfileSelector.SelectedItem as SelectorItem)?.LongTerm;
    private bool IsEditingExisting => CurrentLongTerm is not null;

    private void ProfileSelector_SelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        if (_suppressEvents) return;
        LoadSelection();
    }

    /// <summary>Populate the editable fields from whatever the selector points at.</summary>
    private void LoadSelection()
    {
        _discoveryCts?.Cancel();
        _debounce.Stop();
        HideBanners();
        _suppressEvents = true;

        var lt = CurrentLongTerm;
        if (lt is null)
        {
            ProfileNameBox.Text = string.Empty;
            AccessKeyBox.Text = string.Empty;
            SetSecret(string.Empty);
            MfaBox.Text = string.Empty;
        }
        else
        {
            var cred = LoadCredentialsSafe();
            var keys = cred.MergedKeys(lt);
            ProfileNameBox.Text = ProfileNaming.DisplayName(lt);
            AccessKeyBox.Text = (keys.GetValueOrDefault("aws_access_key_id") ?? string.Empty).Trim();
            SetSecret((keys.GetValueOrDefault("aws_secret_access_key") ?? string.Empty).Trim());
            var device = keys.GetValueOrDefault("aws_mfa_device") ?? keys.GetValueOrDefault("mfa_serial") ?? string.Empty;
            MfaBox.Text = device.Trim();
        }

        // Chrome for edit vs. add mode.
        ProfileNameBox.IsReadOnly = IsEditingExisting;
        ProfileNameBox.Background = IsEditingExisting ? NeutralBg : System.Windows.Media.Brushes.White;
        EditingNameHint.Visibility = IsEditingExisting ? Visibility.Visible : Visibility.Collapsed;
        DeleteButton.Visibility = IsEditingExisting ? Visibility.Visible : Visibility.Collapsed;
        PasteCard.Visibility = IsEditingExisting ? Visibility.Collapsed : Visibility.Visible;
        SaveButton.Content = IsEditingExisting ? "Save changes" : "Add profile";

        // Reset secret reveal to masked on every selection change.
        ForceMaskSecret();

        SetMfa(MfaKind.Idle);
        _suppressEvents = false;
        RunValidation();
    }

    // MARK: - Validation

    private void Field_TextChanged(object sender, TextChangedEventArgs e)
    {
        if (_suppressEvents) return;
        ScheduleValidation();
    }

    private void ScheduleValidation()
    {
        _debounce.Stop();
        _debounce.Start();
    }

    /// <summary>Display names already present, excluding the one being edited so a same-name save
    /// isn't flagged as a duplicate.</summary>
    private ISet<string> OtherDisplayNames()
    {
        var editing = CurrentLongTerm;
        return new HashSet<string>(
            _existingLongTerms.Where(lt => lt != editing).Select(ProfileNaming.DisplayName),
            StringComparer.Ordinal);
    }

    private void RunValidation()
    {
        var name = ProfileNameBox.Text;
        var akid = AccessKeyBox.Text;
        var secret = SecretValue;

        _nameError = CredentialFieldValidation.ProfileNameError(name, OtherDisplayNames());
        _accessError = CredentialFieldValidation.AccessKeyIdError(akid);
        _secretError = CredentialFieldValidation.SecretAccessKeyError(secret);

        ShowGatedError(ProfileNameError, _nameError, name);
        ShowGatedError(AccessKeyError, _accessError, akid);
        ShowGatedError(SecretError, _secretError, secret);

        var trimmedDevice = MfaBox.Text.Trim();
        if (trimmedDevice.Length > 0)
        {
            _discoveryCts?.Cancel();
            SetBusy(false);
            var deviceErr = CredentialFieldValidation.MfaDeviceError(trimmedDevice);
            SetMfa(deviceErr is not null ? MfaKind.Missing : MfaKind.Present, arn: trimmedDevice, reason: deviceErr);
            UpdateSaveState();
            return;
        }

        if (_accessError is null && _secretError is null)
        {
            SetMfa(MfaKind.Loading);
            _ = DiscoverAsync(akid.Trim(), secret.Trim());
        }
        else
        {
            _discoveryCts?.Cancel();
            SetBusy(false);
            SetMfa(MfaKind.Idle);
        }
        UpdateSaveState();
    }

    /// <summary>Field errors are only surfaced once the field has content, so a freshly opened
    /// "Add new profile…" form starts clean instead of shouting "required" on every row.</summary>
    private static void ShowGatedError(TextBlock target, string? error, string value)
    {
        var show = !string.IsNullOrWhiteSpace(value) && error is not null;
        target.Text = show ? error : string.Empty;
        target.Visibility = show ? Visibility.Visible : Visibility.Collapsed;
    }

    private async Task DiscoverAsync(string akid, string secret)
    {
        _discoveryCts?.Cancel();
        var cts = new CancellationTokenSource();
        _discoveryCts = cts;
        var token = cts.Token;

        SetBusy(true);
        (MfaKind kind, string? arn, IReadOnlyList<string> devices, string? reason) resolved;
        try
        {
            var all = await AwsCloudCalls.ListMfaDevicesForCallerAsync(akid, secret).ConfigureAwait(true);
            var virtualArns = all.Where(CredentialRegex.IsMfaArn).ToList();
            if (virtualArns.Count == 1)
            {
                resolved = (MfaKind.Discovered, virtualArns[0], Array.Empty<string>(), null);
            }
            else if (virtualArns.Count > 1)
            {
                resolved = (MfaKind.Ambiguous, null, virtualArns, null);
            }
            else if (all.Count == 0)
            {
                resolved = (MfaKind.Missing, null, Array.Empty<string>(),
                    "No MFA device found for this account. Enable a virtual MFA authenticator app in the AWS Console first.");
            }
            else
            {
                resolved = (MfaKind.Missing, null, Array.Empty<string>(),
                    "No virtual MFA device found. This app needs an authenticator-app MFA device (arn:aws:iam::…:mfa/…). Hardware security keys are not supported.");
            }
        }
        catch (AwsCloudCalls.ListMfaDevicesException ex) when (ex.IsAccessDenied)
        {
            resolved = (MfaKind.Missing, null, Array.Empty<string>(),
                "AWS denied the MFA device lookup. Paste the device ARN into the field above (arn:aws:iam::…:mfa/…).");
        }
        catch (Exception ex)
        {
            resolved = (MfaKind.Missing, null, Array.Empty<string>(),
                $"Could not reach AWS: {ex.Message}. Paste the device ARN manually or try again.");
        }

        if (token.IsCancellationRequested) return;
        // Guard against a stale result landing after the user typed an ARN or changed keys.
        if (MfaBox.Text.Trim().Length != 0) return;

        SetMfa(resolved.kind, resolved.arn, resolved.devices, resolved.reason);
        SetBusy(false);
        UpdateSaveState();
    }

    private void SetBusy(bool busy)
    {
        _busy = busy;
        BusyIndicator.Visibility = busy ? Visibility.Visible : Visibility.Collapsed;
        UpdateSaveState();
    }

    private bool CanSave()
    {
        if (_busy) return false;
        if (_nameError is not null || _accessError is not null || _secretError is not null) return false;
        if (string.IsNullOrWhiteSpace(ProfileNameBox.Text)) return false;
        return _mfaKind is MfaKind.Present or MfaKind.Discovered;
    }

    private void UpdateSaveState() => SaveButton.IsEnabled = CanSave();

    // MARK: - MFA status rendering

    private void SetMfa(MfaKind kind, string? arn = null, IReadOnlyList<string>? devices = null, string? reason = null)
    {
        _mfaKind = kind;
        _mfaArn = arn;
        _mfaDevices = devices ?? Array.Empty<string>();
        _mfaReason = reason;
        RenderMfa();
    }

    private void RenderMfa()
    {
        ChooseDeviceButton.Visibility = _mfaKind == MfaKind.Ambiguous ? Visibility.Visible : Visibility.Collapsed;
        MfaStatusTitle.Visibility = Visibility.Collapsed;

        switch (_mfaKind)
        {
            case MfaKind.Present:
                MfaStatusIcon.Text = "✓";
                MfaStatusIcon.Foreground = Green;
                MfaStatusTitle.Text = "MFA device set";
                MfaStatusTitle.Foreground = Green;
                MfaStatusTitle.Visibility = Visibility.Visible;
                MfaStatusDetail.Text = _mfaArn ?? string.Empty;
                MfaStatusDetail.Foreground = Gray;
                Tint(GreenBg, GreenBorder);
                break;
            case MfaKind.Discovered:
                MfaStatusIcon.Text = "✦";
                MfaStatusIcon.Foreground = Blue;
                MfaStatusTitle.Text = "Virtual MFA device auto-discovered via AWS";
                MfaStatusTitle.Foreground = Blue;
                MfaStatusTitle.Visibility = Visibility.Visible;
                MfaStatusDetail.Text = _mfaArn ?? string.Empty;
                MfaStatusDetail.Foreground = Gray;
                Tint(GreenBg, GreenBorder);
                break;
            case MfaKind.Ambiguous:
                MfaStatusIcon.Text = "?";
                MfaStatusIcon.Foreground = Orange;
                MfaStatusDetail.Text = $"{_mfaDevices.Count} virtual MFA devices found — press \"Choose device…\" to select one.";
                MfaStatusDetail.Foreground = Orange;
                Tint(OrangeBg, OrangeBorder);
                break;
            case MfaKind.Missing:
                MfaStatusIcon.Text = "!";
                MfaStatusIcon.Foreground = Red;
                MfaStatusDetail.Text = _mfaReason ?? "MFA device unavailable.";
                MfaStatusDetail.Foreground = Red;
                Tint(RedBg, RedBorder);
                break;
            case MfaKind.Loading:
                MfaStatusIcon.Text = "⏳";
                MfaStatusIcon.Foreground = Gray;
                MfaStatusDetail.Text = "Looking up virtual MFA devices in AWS…";
                MfaStatusDetail.Foreground = Gray;
                Tint(NeutralBg, NeutralBorder);
                break;
            default: // Idle
                MfaStatusIcon.Text = "🔑";
                MfaStatusIcon.Foreground = Gray;
                MfaStatusDetail.Text = "Enter a valid access key and secret to auto-discover the MFA device, or paste the ARN above.";
                MfaStatusDetail.Foreground = Gray;
                Tint(NeutralBg, NeutralBorder);
                break;
        }
    }

    private void Tint(Brush background, Brush border)
    {
        MfaStatusBorder.Background = background;
        MfaStatusBorder.BorderBrush = border;
    }

    private void ChooseDeviceButton_Click(object sender, RoutedEventArgs e)
    {
        if (_mfaKind != MfaKind.Ambiguous || _mfaDevices.Count == 0) return;
        var picker = new MfaDevicePickerWindow(ProfileNameBox.Text.Trim(), _mfaDevices) { Owner = this };
        if (picker.ShowDialog() == true && !string.IsNullOrEmpty(picker.SelectedSerial))
        {
            _suppressEvents = true;
            MfaBox.Text = picker.SelectedSerial;
            _suppressEvents = false;
            RunValidation();
        }
    }

    // MARK: - Secret reveal

    private string SecretValue =>
        SecretTextBox.Visibility == Visibility.Visible ? SecretTextBox.Text : SecretPasswordBox.Password;

    private void SetSecret(string value)
    {
        _syncingSecret = true;
        SecretPasswordBox.Password = value;
        SecretTextBox.Text = value;
        _syncingSecret = false;
    }

    private void ForceMaskSecret()
    {
        _syncingSecret = true;
        SecretPasswordBox.Password = SecretValue;
        _syncingSecret = false;
        SecretTextBox.Visibility = Visibility.Collapsed;
        SecretPasswordBox.Visibility = Visibility.Visible;
        RevealSecretButton.Content = "Show";
    }

    private void RevealSecretButton_Click(object sender, RoutedEventArgs e)
    {
        var revealing = SecretPasswordBox.Visibility == Visibility.Visible;
        _syncingSecret = true;
        if (revealing)
        {
            SecretTextBox.Text = SecretPasswordBox.Password;
            SecretPasswordBox.Visibility = Visibility.Collapsed;
            SecretTextBox.Visibility = Visibility.Visible;
            RevealSecretButton.Content = "Hide";
            SecretTextBox.Focus();
            SecretTextBox.CaretIndex = SecretTextBox.Text.Length;
        }
        else
        {
            SecretPasswordBox.Password = SecretTextBox.Text;
            SecretTextBox.Visibility = Visibility.Collapsed;
            SecretPasswordBox.Visibility = Visibility.Visible;
            RevealSecretButton.Content = "Show";
        }
        _syncingSecret = false;
    }

    private void SecretPasswordBox_PasswordChanged(object sender, RoutedEventArgs e)
    {
        if (_suppressEvents || _syncingSecret) return;
        ScheduleValidation();
    }

    private void SecretTextBox_TextChanged(object sender, TextChangedEventArgs e)
    {
        if (_suppressEvents || _syncingSecret) return;
        ScheduleValidation();
    }

    // MARK: - Paste received credentials

    private void PasteButton_Click(object sender, RoutedEventArgs e)
    {
        string raw;
        try
        {
            raw = Clipboard.ContainsText() ? Clipboard.GetText() : string.Empty;
        }
        catch (Exception ex)
        {
            ShowSaveError($"Could not read the clipboard: {ex.Message}");
            return;
        }

        if (string.IsNullOrWhiteSpace(raw))
        {
            ShowSaveError("The clipboard is empty. Copy the credentials block first, then press Paste received credentials.");
            return;
        }

        var extracted = CredentialBlobParser.Extract(raw);
        if (extracted.IsEmpty)
        {
            ShowSaveError("Couldn't find any credential details in the clipboard. Copy the block or enrollment message your IT/cloud team sent (it contains an Account, an AKIA… key, and/or an arn:aws:iam:…:mfa/… device), then try again.");
            return;
        }

        _suppressEvents = true;
        if (extracted.ProfileName is not null) ProfileNameBox.Text = extracted.ProfileName;
        if (extracted.AccessKeyId is not null) AccessKeyBox.Text = extracted.AccessKeyId;
        if (extracted.SecretAccessKey is not null) SetSecret(extracted.SecretAccessKey);
        if (extracted.MfaDevice is not null) MfaBox.Text = extracted.MfaDevice;
        _suppressEvents = false;

        ForceMaskSecret();
        SetMfa(MfaKind.Idle);
        RunValidation();

        var labels = extracted.ImportedLabels();
        var what = labels.Count == 0 ? "the details" : string.Join(", ", labels);
        var scope = string.IsNullOrEmpty(extracted.ProfileName) ? string.Empty : $" for \"{extracted.ProfileName}\"";
        ShowInfo($"Imported {what}{scope} from the clipboard. Fill in anything still missing, then press Add profile.");
    }

    // MARK: - Save

    private void SaveButton_Click(object sender, RoutedEventArgs e)
    {
        if (!CanSave()) return;
        try
        {
            SaveProfile();
            _onProfilesChanged();
            Close();
        }
        catch (Exception ex)
        {
            ShowSaveError($"Could not write credentials file: {ex.Message}");
            AppLogger.Warning($"Profile editor save failed: {ex.Message}");
        }
    }

    private void SaveProfile()
    {
        var display = ProfileNameBox.Text.Trim();
        var longTerm = ProfileNaming.LongTermName(display);
        var akid = AccessKeyBox.Text.Trim();
        var secret = SecretValue.Trim();

        string? resolvedDevice = _mfaKind switch
        {
            MfaKind.Present or MfaKind.Discovered => _mfaArn,
            _ => null,
        };

        var file = File.Exists(MfaConstants.AwsCredentialsPath)
            ? AwsIniFile.Load(MfaConstants.AwsCredentialsPath)
            : new AwsIniFile();

        var merged = new Dictionary<string, string>(StringComparer.Ordinal)
        {
            ["aws_access_key_id"] = akid,
            ["aws_secret_access_key"] = secret,
        };
        if (!string.IsNullOrEmpty(resolvedDevice))
        {
            merged["aws_mfa_device"] = resolvedDevice;
        }
        file.SetSection(longTerm, merged);

        // Normalise MFA storage: drop the stored ARN when cleared so the next sign-in
        // re-discovers it, and always strip any legacy mfa_serial.
        if (resolvedDevice is null)
        {
            file.RemoveKeys(longTerm, new[] { "aws_mfa_device" });
        }
        file.RemoveKeys(longTerm, new[] { "mfa_serial" });

        file.SaveAtomic(MfaConstants.AwsCredentialsPath);
        AppLogger.Info($"Profile editor: saved profile {display}");
    }

    // MARK: - Delete

    private void DeleteButton_Click(object sender, RoutedEventArgs e)
    {
        var longTerm = CurrentLongTerm;
        if (longTerm is null) return;
        var display = ProfileNaming.DisplayName(longTerm);

        var dialog = new DeleteProfileConfirmWindow(display) { Owner = this };
        if (dialog.ShowDialog() != true) return;

        try
        {
            DeleteProfile(longTerm, display);
            _onProfilesChanged();
            HideBanners();
            ReloadProfiles(preferredLongTerm: null);
            ShowInfo($"Deleted profile \"{display}\".");
        }
        catch (Exception ex)
        {
            ShowSaveError($"Could not delete profile: {ex.Message}");
            AppLogger.Warning($"Profile editor delete failed: {ex.Message}");
        }
    }

    private static void DeleteProfile(string longTerm, string display)
    {
        var file = AwsIniFile.Load(MfaConstants.AwsCredentialsPath);
        file.RemoveSection(longTerm);   // [name-long-term]
        file.RemoveSection(display);    // [name] — the short-lived MFA session
        file.SaveAtomic(MfaConstants.AwsCredentialsPath);

        // Config cleanup is optional and must not fail the operation.
        try
        {
            if (File.Exists(MfaConstants.AwsConfigPath))
            {
                var config = AwsIniFile.Load(MfaConstants.AwsConfigPath);
                var changed = config.RemoveSection(ProfileNaming.ConfigSectionName(longTerm));
                changed = config.RemoveSection(ProfileNaming.ConfigSectionName(display)) || changed;
                if (changed) config.SaveAtomic(MfaConstants.AwsConfigPath);
            }
        }
        catch (Exception ex)
        {
            AppLogger.Debug($"Profile editor: config cleanup skipped: {ex.Message}");
        }

        AppLogger.Info($"Profile editor: deleted profile {display}");
    }

    // MARK: - Banners

    private void HideBanners()
    {
        InfoBanner.Visibility = Visibility.Collapsed;
        SaveErrorBanner.Visibility = Visibility.Collapsed;
    }

    private void ShowInfo(string message)
    {
        SaveErrorBanner.Visibility = Visibility.Collapsed;
        InfoText.Text = message;
        InfoBanner.Visibility = Visibility.Visible;
    }

    private void ShowSaveError(string message)
    {
        InfoBanner.Visibility = Visibility.Collapsed;
        SaveErrorText.Text = message;
        SaveErrorBanner.Visibility = Visibility.Visible;
    }

    // MARK: - Helpers

    private static AwsIniFile LoadCredentialsSafe()
    {
        try
        {
            return File.Exists(MfaConstants.AwsCredentialsPath)
                ? AwsIniFile.Load(MfaConstants.AwsCredentialsPath)
                : new AwsIniFile();
        }
        catch (Exception ex)
        {
            AppLogger.Warning($"Profile editor: could not load credentials: {ex.Message}");
            return new AwsIniFile();
        }
    }

    private void DoneButton_Click(object sender, RoutedEventArgs e) => Close();
}

/// <summary>
/// Single-instance presenter for <see cref="ProfileEditorWindow"/>. Mirrors the macOS
/// <c>ProfileEditorController</c>: while a window is already open, further requests bring it
/// to the front (and re-sync it with disk) instead of stacking duplicates.
/// </summary>
internal static class ProfileEditorController
{
    private static ProfileEditorWindow? _current;

    public static bool IsOpen => _current is not null;

    public static void Show(Action onProfilesChanged)
    {
        if (_current is not null)
        {
            _current.ReloadProfiles(null);
            _current.Activate();
            return;
        }

        var window = new ProfileEditorWindow(onProfilesChanged);
        _current = window;
        window.Closed += (_, _) => _current = null;
        window.Show();
        window.Activate();
    }
}
