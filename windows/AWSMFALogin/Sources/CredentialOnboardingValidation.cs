using System;
using System.Collections.Generic;
using System.Text.RegularExpressions;

namespace AWSMFALogin.Sources;

/// <summary>
/// Field-level format rules used while validating a pasted credential block during
/// onboarding. Mirrors the macOS <c>CredentialRegex</c> patterns so both platforms
/// accept / reject exactly the same input.
/// </summary>
internal static class CredentialRegex
{
    /// <summary>AWS long-term access key id: <c>AKIA</c> + 16 uppercase letters/digits (20 total).</summary>
    public static readonly Regex AccessKeyId = new("^AKIA[A-Z0-9]{16}$", RegexOptions.Compiled);

    /// <summary>AWS secret access key: exactly 40 chars, alphanumeric plus <c>+</c> and <c>/</c>.</summary>
    public static readonly Regex SecretKey = new("^[A-Za-z0-9+/]{40}$", RegexOptions.Compiled);

    /// <summary>Virtual / hardware OTP MFA device ARN (<c>arn:aws:iam::NNNNNNNNNNNN:mfa/...</c>).</summary>
    public static readonly Regex MfaDeviceArn = new(@"^arn:aws:iam::[0-9]{12}:mfa/[A-Za-z0-9+=,.@_\-/]+$", RegexOptions.Compiled);

    /// <summary>Used to filter <c>IAM:ListMFADevices</c> results down to virtual MFA ARNs.</summary>
    public static bool IsMfaArn(string s) => MfaDeviceArn.IsMatch(s);
}

/// <summary>The resolution state of a profile's <c>aws_mfa_device</c> during onboarding.</summary>
internal enum OnboardingMfaStateKind
{
    /// <summary><c>aws_mfa_device</c> was present and valid in the pasted block.</summary>
    Present,
    /// <summary>Discovered via <c>IAM:ListMFADevices</c> because the block lacked it.</summary>
    Discovered,
    /// <summary>Multiple virtual MFA devices found — the user must choose one.</summary>
    Ambiguous,
    /// <summary>Lookup denied, no devices, or only non-virtual devices registered.</summary>
    Missing,
    /// <summary>Auto-discovery lookup is still in flight (or pending).</summary>
    Loading,
}

/// <summary>Resolved MFA state for a single onboarding profile.</summary>
internal sealed class OnboardingMfaState
{
    public OnboardingMfaStateKind Kind { get; init; }
    /// <summary>Set for <see cref="OnboardingMfaStateKind.Present"/> / <see cref="OnboardingMfaStateKind.Discovered"/>.</summary>
    public string? Arn { get; init; }
    /// <summary>Set for <see cref="OnboardingMfaStateKind.Ambiguous"/> (already filtered to virtual ARNs).</summary>
    public IReadOnlyList<string>? Devices { get; init; }
    /// <summary>Human-readable reason for <see cref="OnboardingMfaStateKind.Missing"/>.</summary>
    public string? Reason { get; init; }

    public static OnboardingMfaState Present(string arn) => new() { Kind = OnboardingMfaStateKind.Present, Arn = arn };
    public static OnboardingMfaState Discovered(string arn) => new() { Kind = OnboardingMfaStateKind.Discovered, Arn = arn };
    public static OnboardingMfaState Ambiguous(IReadOnlyList<string> devices) => new() { Kind = OnboardingMfaStateKind.Ambiguous, Devices = devices };
    public static OnboardingMfaState MissingReason(string reason) => new() { Kind = OnboardingMfaStateKind.Missing, Reason = reason };
    public static OnboardingMfaState Loading() => new() { Kind = OnboardingMfaStateKind.Loading };
}

/// <summary>Result of validating a single <c>[name-long-term]</c> section from the pasted text.</summary>
internal sealed class OnboardingProfileResult
{
    /// <summary>The long-term profile name (section header) — also the stable id.</summary>
    public required string Id { get; init; }
    public required string AccessKeyId { get; init; }
    /// <summary>Per-field validation errors (empty = all fields pass regex).</summary>
    public List<string> FieldErrors { get; init; } = new();
    public OnboardingMfaState Mfa { get; set; } = OnboardingMfaState.Loading();

    public bool IsReady =>
        FieldErrors.Count == 0 &&
        (Mfa.Kind == OnboardingMfaStateKind.Present || Mfa.Kind == OnboardingMfaStateKind.Discovered);

    public string? MfaDeviceArn => Mfa.Kind switch
    {
        OnboardingMfaStateKind.Present or OnboardingMfaStateKind.Discovered => Mfa.Arn,
        _ => null,
    };
}

/// <summary>Outcome of the synchronous structural validation pass.</summary>
internal sealed class OnboardingValidation
{
    public List<OnboardingProfileResult> Profiles { get; init; } = new();
    /// <summary>Top-level problem with the whole block (e.g. no <c>-long-term</c> sections).</summary>
    public string? ParseError { get; init; }
}

/// <summary>
/// Pure (no UI, no network) parsing + regex validation of a pasted AWS credential block.
/// The window layer runs this synchronously on every keystroke (debounced), then performs
/// async <c>IAM:ListMFADevices</c> discovery for profiles whose MFA state is
/// <see cref="OnboardingMfaStateKind.Loading"/>.
/// </summary>
internal static class CredentialOnboardingValidator
{
    /// <summary>
    /// Parse and validate <paramref name="pastedText"/>. Profiles that pass all field
    /// checks but have no <c>aws_mfa_device</c> are returned with
    /// <see cref="OnboardingMfaStateKind.Loading"/> so the caller can auto-discover them.
    /// </summary>
    public static OnboardingValidation Validate(string pastedText)
    {
        var text = pastedText.Trim();
        if (text.Length == 0)
        {
            return new OnboardingValidation();
        }

        var parsed = AwsIniFile.Parse(text);
        var allSectionNames = new List<string>();
        foreach (var s in parsed.Sections) allSectionNames.Add(s.Name);

        var longTermNames = new List<string>();
        foreach (var name in allSectionNames)
        {
            if (name.EndsWith(MfaConstants.LongTermSuffix, StringComparison.Ordinal)) longTermNames.Add(name);
        }

        string? parseError = null;
        if (longTermNames.Count == 0)
        {
            if (allSectionNames.Count == 0)
            {
                parseError = $"No credential sections found. The block must start with a line like [myprofile{MfaConstants.LongTermSuffix}].";
            }
            else
            {
                var listed = string.Join(", ", allSectionNames.ConvertAll(n => $"[{n}]"));
                parseError = $"Profile name must end with \"{MfaConstants.LongTermSuffix}\". Found: {listed}.";
            }
        }

        var placeholders = MfaConstants.CredentialPlaceholders.All;
        var results = new List<OnboardingProfileResult>(longTermNames.Count);

        foreach (var name in longTermNames)
        {
            var keys = parsed.MergedKeys(name);
            var errors = new List<string>();

            var akid = (keys.TryGetValue("aws_access_key_id", out var rawAkid) ? rawAkid : string.Empty).Trim();
            if (akid.Length == 0)
            {
                errors.Add("aws_access_key_id is missing.");
            }
            else if (Array.IndexOf(placeholders, akid) >= 0)
            {
                errors.Add("aws_access_key_id still contains a placeholder — replace it with your real key.");
            }
            else if (!CredentialRegex.AccessKeyId.IsMatch(akid))
            {
                errors.Add($"aws_access_key_id looks wrong — expected AKIA followed by 16 uppercase letters/digits (20 chars total). Got: {Prefix(akid, 24)}.");
            }

            var secret = (keys.TryGetValue("aws_secret_access_key", out var rawSecret) ? rawSecret : string.Empty).Trim();
            if (secret.Length == 0)
            {
                errors.Add("aws_secret_access_key is missing.");
            }
            else if (Array.IndexOf(placeholders, secret) >= 0)
            {
                errors.Add("aws_secret_access_key still contains a placeholder — replace it with your real secret.");
            }
            else if (!CredentialRegex.SecretKey.IsMatch(secret))
            {
                errors.Add($"aws_secret_access_key looks wrong — expected 40 alphanumeric/+/ characters. Got {secret.Length} chars.");
            }

            var rawDevice = (keys.TryGetValue("aws_mfa_device", out var rawDev) ? rawDev : string.Empty).Trim();
            // Fall back to the legacy mfa_serial key if aws_mfa_device is absent.
            if (rawDevice.Length == 0 && keys.TryGetValue("mfa_serial", out var rawSerial))
            {
                rawDevice = rawSerial.Trim();
            }

            OnboardingMfaState mfa;
            if (rawDevice.Length > 0 && Array.IndexOf(placeholders, rawDevice) < 0)
            {
                if (CredentialRegex.IsMfaArn(rawDevice))
                {
                    mfa = OnboardingMfaState.Present(rawDevice);
                }
                else
                {
                    errors.Add($"aws_mfa_device looks wrong — expected arn:aws:iam::NNNNNNNNNNNN:mfa/username. Got: {Prefix(rawDevice, 60)}.");
                    mfa = OnboardingMfaState.Loading();
                }
            }
            else
            {
                mfa = errors.Count == 0
                    ? OnboardingMfaState.Loading()
                    : OnboardingMfaState.MissingReason("Fix the errors above before auto-discovery can run.");
            }

            results.Add(new OnboardingProfileResult
            {
                Id = name,
                AccessKeyId = akid.Length == 0 ? "—" : akid,
                FieldErrors = errors,
                Mfa = mfa,
            });
        }

        return new OnboardingValidation { Profiles = results, ParseError = parseError };
    }

    private static string Prefix(string s, int max) => s.Length <= max ? s : s.Substring(0, max);
}
