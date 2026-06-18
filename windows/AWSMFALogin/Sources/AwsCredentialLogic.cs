using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;

namespace AWSMFALogin.Sources;

internal static class AwsCredentialLogic
{
    private const string ExpirationFormat = "yyyy-MM-dd HH:mm:ss";
    private const string DeactivatedTimestampFormat = "yyyy-MM-dd HH:mm:ss 'UTC'";

    public static List<string> LongTermProfiles(AwsIniFile credentials)
    {
        var names = new List<string>();
        foreach (var section in credentials.Sections)
        {
            if (!section.Name.EndsWith(MfaConstants.LongTermSuffix, StringComparison.Ordinal)) continue;
            var keys = credentials.MergedKeys(section.Name);
            if (!keys.ContainsKey("aws_access_key_id") || !keys.ContainsKey("aws_secret_access_key")) continue;
            var token = keys.GetValueOrDefault("aws_session_token", string.Empty).Trim();
            if (token.Length > 0) continue;
            names.Add(section.Name);
        }
        names.Sort(StringComparer.Ordinal);
        return names;
    }

    public static (bool valid, DateTime? expiration) SessionValidity(string longTermProfile, AwsIniFile credentials)
    {
        var display = ProfileNaming.DisplayName(longTermProfile);
        var keys = credentials.MergedKeys(display);
        if (!keys.TryGetValue("expiration", out var raw)) return (false, null);
        raw = raw.Trim();
        if (raw.Length == 0) return (false, null);
        if (!DateTime.TryParseExact(raw, ExpirationFormat, CultureInfo.InvariantCulture,
                DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal, out var dt))
        {
            return (false, null);
        }
        var nowUtc = DateTime.UtcNow;
        return dt > nowUtc ? (true, dt) : (false, dt);
    }

    /// <summary>
    /// Parse the 12-digit account ID from an MFA-device ARN, e.g.
    /// <c>arn:aws:iam::714967089364:mfa/user</c> → <c>714967089364</c>. Returns <c>null</c>
    /// for malformed or non-numeric ARNs.
    /// </summary>
    public static string? AccountIdFromMfaSerial(string serial)
    {
        if (string.IsNullOrEmpty(serial)) return null;
        var parts = serial.Split(':');
        if (parts.Length < 5) return null;
        var candidate = parts[4];
        if (candidate.Length != 12) return null;
        foreach (var c in candidate)
        {
            if (c < '0' || c > '9') return null;
        }
        return candidate;
    }

    public static string? MfaSerial(string longTermProfile, AwsIniFile config, AwsIniFile credentials)
    {
        var section = ProfileNaming.ConfigSectionName(longTermProfile);
        var configKeys = config.MergedKeys(section);
        foreach (var key in new[] { "mfa_serial", "aws_mfa_device" })
        {
            if (configKeys.TryGetValue(key, out var v))
            {
                var trimmed = v.Trim();
                if (trimmed.Length > 0) return trimmed;
            }
        }
        var credKeys = credentials.MergedKeys(longTermProfile);
        foreach (var key in new[] { "mfa_serial", "aws_mfa_device" })
        {
            if (credKeys.TryGetValue(key, out var v))
            {
                var trimmed = v.Trim();
                if (trimmed.Length > 0) return trimmed;
            }
        }
        return null;
    }

    public static string ResolveRegion(string longTermProfile, AwsIniFile config)
    {
        var section = ProfileNaming.ConfigSectionName(longTermProfile);
        if (config.MergedKeys(section).TryGetValue("region", out var r1))
        {
            var v = r1.Trim();
            if (v.Length > 0) return v;
        }
        var env1 = Environment.GetEnvironmentVariable("AWS_REGION")?.Trim();
        if (!string.IsNullOrEmpty(env1)) return env1;
        var env2 = Environment.GetEnvironmentVariable("AWS_DEFAULT_REGION")?.Trim();
        if (!string.IsNullOrEmpty(env2)) return env2;
        return "us-east-1";
    }

    public static string ExpirationString(DateTime expiration)
    {
        var utc = expiration.Kind == DateTimeKind.Utc ? expiration : expiration.ToUniversalTime();
        return utc.ToString(ExpirationFormat, CultureInfo.InvariantCulture);
    }

    public static (string field, string value)? PreservedMfaKeys(IDictionary<string, string> keys)
    {
        foreach (var key in new[] { "mfa_serial", "aws_mfa_device" })
        {
            if (keys.TryGetValue(key, out var v))
            {
                var trimmed = v.Trim();
                if (trimmed.Length > 0) return (key, trimmed);
            }
        }
        return null;
    }

    public static void MergeMfaSession(AwsIniFile credentials, string longTermProfile, MfaTemporaryCredentials sts)
    {
        var display = ProfileNaming.DisplayName(longTermProfile);
        var merged = new Dictionary<string, string>(StringComparer.Ordinal)
        {
            ["aws_access_key_id"] = sts.AccessKeyId,
            ["aws_secret_access_key"] = sts.SecretAccessKey,
            ["aws_session_token"] = sts.SessionToken,
            // boto3 historically also reads `aws_security_token`; keep parity with the Python CLI.
            ["aws_security_token"] = sts.SessionToken,
            ["expiration"] = ExpirationString(sts.Expiration),
        };
        credentials.SetSection(display, merged);
        credentials.SaveAtomic(MfaConstants.AwsCredentialsPath);
    }

    public static void BackupDeactivatedKey(string profile, string accessKeyId, string secretAccessKey)
    {
        var deactivated = AwsIniFile.Load(MfaConstants.DeactivatedCredentialsPath);
        var stamp = DateTime.Now.ToString("yyyyMMdd_HHmmss", CultureInfo.InvariantCulture);
        var section = $"{profile}_deactivated_{stamp}";
        deactivated.SetSection(section, new Dictionary<string, string>(StringComparer.Ordinal)
        {
            ["aws_access_key_id"] = accessKeyId,
            ["aws_secret_access_key"] = secretAccessKey,
            ["deactivated_at"] = DateTime.UtcNow.ToString(DeactivatedTimestampFormat, CultureInfo.InvariantCulture),
            ["original_profile"] = profile,
        });
        deactivated.SaveAtomic(MfaConstants.DeactivatedCredentialsPath);
    }

    public static string? AccessKeyId(string longTermProfile, AwsIniFile credentials)
    {
        return credentials.MergedKeys(longTermProfile).TryGetValue("aws_access_key_id", out var v) ? v : null;
    }

    public static string? SecretAccessKey(string longTermProfile, AwsIniFile credentials)
    {
        return credentials.MergedKeys(longTermProfile).TryGetValue("aws_secret_access_key", out var v) ? v : null;
    }

    /// <summary>
    /// Cache an auto-discovered MFA device serial into the long-term section of
    /// <c>~/.aws/credentials</c> under the <c>aws_mfa_device</c> key (the same key
    /// the placeholder template uses, and the convention inherited from the
    /// <c>aws-mfa</c> Python tool this project descends from). The reader
    /// (<see cref="MfaSerial"/>) accepts both <c>aws_mfa_device</c> and
    /// <c>mfa_serial</c>, so existing files keep working.
    /// </summary>
    public static void PersistMfaSerial(string longTermProfile, string serial, AwsIniFile credentials)
    {
        var trimmed = serial?.Trim();
        if (string.IsNullOrEmpty(trimmed)) return;
        credentials.SetSection(longTermProfile, new Dictionary<string, string>(StringComparer.Ordinal)
        {
            ["aws_mfa_device"] = trimmed,
        });
        credentials.SaveAtomic(MfaConstants.AwsCredentialsPath);
    }

    /// <summary>
    /// True when <paramref name="serial"/> can be used with <c>sts:GetSessionToken</c>
    /// (i.e. accepts a 6-digit TOTP code from an authenticator app or hardware OTP token).
    ///
    /// AWS MFA ARNs encode the device kind in their resource segment:
    ///   - Virtual / hardware OTP : <c>arn:aws:iam::ACCT:mfa/USERNAME</c>           (supported)
    ///   - U2F security key       : <c>arn:aws:iam::ACCT:u2f/user/USERNAME/...</c>  (NOT supported)
    ///   - WebAuthn / passkey     : <c>arn:aws:iam::ACCT:webauthn/...</c>           (NOT supported)
    ///   - SMS (deprecated)       : <c>arn:aws:iam::ACCT:sms-mfa/...</c>            (NOT supported)
    ///
    /// Non-OTP devices can't satisfy <c>GetSessionToken</c>'s <c>--token-code</c>
    /// parameter, so we filter them out of auto-discovery results and reject them
    /// when the user pastes one manually. Bare alphanumeric serials (hardware token
    /// serials like <c>GAHT12345678</c>) are accepted as-is — they're not ARNs, so
    /// the heuristic only applies to strings starting with <c>arn:</c>.
    /// </summary>
    public static bool IsTotpCompatibleMfaSerial(string? serial)
    {
        var trimmed = serial?.Trim().ToLowerInvariant();
        if (string.IsNullOrEmpty(trimmed)) return false;
        if (!trimmed.StartsWith("arn:", StringComparison.Ordinal)) return true;
        return trimmed.Contains(":mfa/")
               && !trimmed.Contains(":u2f/")
               && !trimmed.Contains(":webauthn/")
               && !trimmed.Contains(":sms-mfa/");
    }

    /// <summary>
    /// Best-effort label for a non-TOTP MFA serial so error / log messages can say
    /// "U2F security key" instead of dumping the raw ARN twice. Returns <c>null</c>
    /// when the serial looks like a regular OTP device (or isn't an ARN at all).
    /// </summary>
    public static string? NonTotpMfaKind(string? serial)
    {
        var s = serial?.ToLowerInvariant();
        if (string.IsNullOrEmpty(s)) return null;
        if (s.Contains(":u2f/")) return "U2F security key";
        if (s.Contains(":webauthn/")) return "WebAuthn / passkey";
        if (s.Contains(":sms-mfa/")) return "SMS MFA (deprecated)";
        return null;
    }

    /// <summary>
    /// True when the long-term profile still contains any of the boilerplate
    /// placeholder values (<c>AKIA_KEY_HERE</c>, <c>YOUR_SECRET_HERE</c>,
    /// <c>MFA_ARN_HERE</c>) written by <c>EditCredentialsFile()</c> for an empty
    /// <c>~/.aws/credentials</c>. Sign-in is refused in that case so the app never
    /// sends bogus values to STS.
    /// </summary>
    public static bool HasPlaceholderValues(string longTermProfile, AwsIniFile credentials, AwsIniFile config)
    {
        var credKeys = credentials.MergedKeys(longTermProfile);
        if (MatchesPlaceholder(credKeys, "aws_access_key_id")) return true;
        if (MatchesPlaceholder(credKeys, "aws_secret_access_key")) return true;
        if (MatchesPlaceholder(credKeys, "aws_mfa_device")) return true;
        if (MatchesPlaceholder(credKeys, "mfa_serial")) return true;

        var configSection = ProfileNaming.ConfigSectionName(longTermProfile);
        var configKeys = config.MergedKeys(configSection);
        if (MatchesPlaceholder(configKeys, "mfa_serial")) return true;
        if (MatchesPlaceholder(configKeys, "aws_mfa_device")) return true;
        return false;
    }

    private static bool MatchesPlaceholder(IDictionary<string, string> keys, string field)
    {
        if (!keys.TryGetValue(field, out var raw)) return false;
        var trimmed = raw?.Trim();
        if (string.IsNullOrEmpty(trimmed)) return false;
        foreach (var p in MfaConstants.CredentialPlaceholders.All)
        {
            if (string.Equals(trimmed, p, StringComparison.Ordinal)) return true;
        }
        return false;
    }

    public static List<string> ValidateProfiles(IEnumerable<string> requested, AwsIniFile credentials)
    {
        var longTerms = new HashSet<string>(LongTermProfiles(credentials), StringComparer.Ordinal);
        var displayToLongTerm = longTerms.ToDictionary(ProfileNaming.DisplayName, x => x, StringComparer.Ordinal);
        var result = new List<string>();
        foreach (var raw in requested)
        {
            var trimmed = raw.Trim();
            if (longTerms.Contains(trimmed))
            {
                result.Add(trimmed);
            }
            else if (displayToLongTerm.TryGetValue(trimmed, out var lt))
            {
                result.Add(lt);
            }
        }
        return result;
    }
}
