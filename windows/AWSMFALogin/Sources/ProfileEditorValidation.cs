using System;
using System.Collections.Generic;
using System.Linq;
using System.Text.RegularExpressions;

namespace AWSMFALogin.Sources;

/// <summary>
/// Single-field validation used by the structured Profile Editor. These mirror the macOS
/// <c>CredentialValidation</c> helpers exactly, and reuse the same <see cref="CredentialRegex"/>
/// patterns as the onboarding flow so the two paths never accept / reject different input.
/// </summary>
internal static class CredentialFieldValidation
{
    /// <summary>
    /// Human-readable error for a profile display name, or <c>null</c> when valid.
    /// <paramref name="existingDisplayNames"/> are the names already present in the
    /// credentials file so a brand-new profile can't silently collide with another.
    /// </summary>
    public static string? ProfileNameError(string raw, ISet<string> existingDisplayNames)
    {
        var name = (raw ?? string.Empty).Trim();
        if (name.Length == 0)
        {
            return "Profile name is required.";
        }
        if (name.EndsWith(MfaConstants.LongTermSuffix, StringComparison.Ordinal))
        {
            return $"Don't include \"{MfaConstants.LongTermSuffix}\" — it's added automatically.";
        }
        // Section headers can't contain the INI delimiters or whitespace, or the file
        // would be unparseable after we write it back.
        if (name.IndexOf('[') >= 0 || name.IndexOf(']') >= 0)
        {
            return "Profile name can't contain '[' or ']'.";
        }
        if (name.Any(char.IsWhiteSpace))
        {
            return "Profile name can't contain spaces.";
        }
        if (existingDisplayNames.Contains(name))
        {
            return $"A profile named \"{name}\" already exists.";
        }
        return null;
    }

    /// <summary>Human-readable error for <c>aws_access_key_id</c>, or <c>null</c> when valid.</summary>
    public static string? AccessKeyIdError(string raw)
    {
        var value = (raw ?? string.Empty).Trim();
        if (value.Length == 0)
        {
            return "Access key ID is required.";
        }
        if (Array.IndexOf(MfaConstants.CredentialPlaceholders.All, value) >= 0)
        {
            return "Access key ID still contains a placeholder — replace it with your real key.";
        }
        if (!CredentialRegex.AccessKeyId.IsMatch(value))
        {
            return "Access key ID looks wrong — expected AKIA followed by 16 uppercase letters/digits (20 chars total).";
        }
        return null;
    }

    /// <summary>Human-readable error for <c>aws_secret_access_key</c>, or <c>null</c> when valid.</summary>
    public static string? SecretAccessKeyError(string raw)
    {
        var value = (raw ?? string.Empty).Trim();
        if (value.Length == 0)
        {
            return "Secret access key is required.";
        }
        if (Array.IndexOf(MfaConstants.CredentialPlaceholders.All, value) >= 0)
        {
            return "Secret access key still contains a placeholder — replace it with your real secret.";
        }
        if (!CredentialRegex.SecretKey.IsMatch(value))
        {
            return $"Secret access key looks wrong — expected 40 characters (letters, digits, + and /). Got {value.Length}.";
        }
        return null;
    }

    /// <summary>
    /// Human-readable error for a <em>non-empty</em> <c>aws_mfa_device</c>, or <c>null</c>
    /// when valid. An empty value is not an error here — the caller decides whether to
    /// auto-discover the ARN via <c>IAM:ListMFADevices</c> instead.
    /// </summary>
    public static string? MfaDeviceError(string raw)
    {
        var value = (raw ?? string.Empty).Trim();
        if (value.Length == 0) return null;
        if (Array.IndexOf(MfaConstants.CredentialPlaceholders.All, value) >= 0)
        {
            return "MFA device still contains a placeholder — replace it or leave it blank to auto-discover.";
        }
        if (!CredentialRegex.IsMfaArn(value))
        {
            var kind = AwsCredentialLogic.NonTotpMfaKind(value);
            if (kind is not null)
            {
                return $"{kind} devices aren't supported — this app needs an authenticator-app (virtual TOTP) MFA device.";
            }
            return "MFA device looks wrong — expected arn:aws:iam::NNNNNNNNNNNN:mfa/username.";
        }
        return null;
    }
}

/// <summary>
/// Fields pulled out of an arbitrary pasted blob. Any of these may be <c>null</c> when the
/// source text didn't contain that piece — the Profile Editor fills whatever it finds and
/// leaves the rest for the user.
/// </summary>
internal sealed class ExtractedProfile
{
    public string? ProfileName { get; set; }
    public string? AccessKeyId { get; set; }
    public string? SecretAccessKey { get; set; }
    public string? MfaDevice { get; set; }

    public bool IsEmpty =>
        ProfileName is null && AccessKeyId is null && SecretAccessKey is null && MfaDevice is null;

    /// <summary>Human-readable list of what was found, for the confirmation banner.</summary>
    public List<string> ImportedLabels()
    {
        var labels = new List<string>();
        if (ProfileName is not null) labels.Add("profile name");
        if (AccessKeyId is not null) labels.Add("access key ID");
        if (SecretAccessKey is not null) labels.Add("secret access key");
        if (MfaDevice is not null) labels.Add("MFA device");
        return labels;
    }
}

/// <summary>
/// Tolerant extraction of profile fields from <em>any</em> pasted text. IT teams send
/// credentials in wildly different shapes: a clean <c>[name-long-term]</c> INI block
/// (Password Pusher), or a human "AWS Virtual MFA Enrollment" message with <c>Account:</c> /
/// <c>Device ARN:</c> lines and a paragraph of instructions around them. This scans for the
/// recognizable pieces wherever they appear, so surrounding prose, numbering, and footer
/// text are simply ignored. Mirrors the macOS <c>CredentialValidation.extractProfile</c>.
/// </summary>
internal static class CredentialBlobParser
{
    // Unanchored token shapes for loose back-fill scanning of a larger blob.
    private static readonly Regex AkidToken = new("AKIA[A-Z0-9]{16}", RegexOptions.Compiled);
    private static readonly Regex MfaArnToken = new(@"arn:aws:iam::[0-9]{12}:mfa/[A-Za-z0-9+=,.@_\-/]+", RegexOptions.Compiled);

    public static ExtractedProfile Extract(string text)
    {
        var result = new ExtractedProfile();
        if (string.IsNullOrWhiteSpace(text)) return result;

        // 1) Authoritative INI section (the parser already skips non-`key = value` prose).
        var ini = AwsIniFile.Parse(text);
        var section = ini.Sections.FirstOrDefault(s =>
        {
            var k = ini.MergedKeys(s.Name);
            return k.ContainsKey("aws_access_key_id")
                || k.ContainsKey("aws_secret_access_key")
                || k.ContainsKey("aws_mfa_device")
                || k.ContainsKey("mfa_serial");
        });
        if (section is not null)
        {
            var k = ini.MergedKeys(section.Name);
            result.ProfileName = TrimmedNonEmpty(ProfileNaming.DisplayName(section.Name));
            result.AccessKeyId = TrimmedNonEmpty(k.GetValueOrDefault("aws_access_key_id"));
            result.SecretAccessKey = TrimmedNonEmpty(k.GetValueOrDefault("aws_secret_access_key"));
            result.MfaDevice = TrimmedNonEmpty(
                k.GetValueOrDefault("aws_mfa_device") ?? k.GetValueOrDefault("mfa_serial"));
        }

        // 2) Loose back-fill from the raw text for anything still missing.
        if (result.MfaDevice is null)
        {
            var m = MfaArnToken.Match(text);
            if (m.Success) result.MfaDevice = m.Value;
        }
        if (result.AccessKeyId is null)
        {
            var m = AkidToken.Match(text);
            if (m.Success) result.AccessKeyId = m.Value;
        }
        result.AccessKeyId ??= LabeledValue(text, "aws access key id", "access key id", "access key");
        result.SecretAccessKey ??= LabeledValue(text, "aws secret access key", "secret access key", "secret key", "secret");
        if (result.ProfileName is null)
        {
            var raw = LabeledValue(text, "profile name", "profile", "account name", "account");
            if (raw is not null)
            {
                // A bare 12-digit value is an AWS account ID, not a usable profile name.
                var isAccountId = raw.Length == 12 && raw.All(char.IsDigit);
                if (!isAccountId)
                {
                    result.ProfileName = TrimmedNonEmpty(ProfileNaming.DisplayName(raw));
                }
            }
        }

        return result;
    }

    private static string? TrimmedNonEmpty(string? raw)
    {
        var v = raw?.Trim();
        return string.IsNullOrEmpty(v) ? null : v;
    }

    /// <summary>
    /// Find the value of a <c>key: value</c> or <c>key = value</c> line where the key
    /// (before the first <c>:</c> or <c>=</c>) matches one of <paramref name="keys"/>
    /// (case-insensitive, <c>_</c> treated as space).
    /// </summary>
    private static string? LabeledValue(string text, params string[] keys)
    {
        var wanted = new HashSet<string>(keys, StringComparer.OrdinalIgnoreCase);
        foreach (var rawLine in text.Split('\n'))
        {
            var line = rawLine.TrimEnd('\r');
            var sep = line.IndexOfAny(new[] { ':', '=' });
            if (sep <= 0) continue;
            var left = line.Substring(0, sep).Trim().Replace('_', ' ');
            if (!wanted.Contains(left)) continue;
            var value = line.Substring(sep + 1).Trim();
            if (value.Length > 0) return value;
        }
        return null;
    }
}
