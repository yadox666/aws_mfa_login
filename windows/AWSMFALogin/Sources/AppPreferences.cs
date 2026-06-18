using System;
using System.Collections.Generic;
using System.IO;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace AWSMFALogin.Sources;

internal enum ExtraIamKeyPolicy
{
    /// <summary>Three-button alert (Deactivate / Delete / Skip).</summary>
    Prompt,
    /// <summary>Skip the chooser; run deactivate flow (still confirms per key).</summary>
    Deactivate,
    /// <summary>Skip the chooser; run delete flow (still confirms per key).</summary>
    Delete,
}

internal static class ExtraIamKeyPolicyExtensions
{
    public static string MenuTitle(this ExtraIamKeyPolicy p) => p switch
    {
        ExtraIamKeyPolicy.Prompt => "Ask each time",
        ExtraIamKeyPolicy.Deactivate => "Deactivate (default)",
        ExtraIamKeyPolicy.Delete => "Delete (default)",
        _ => p.ToString(),
    };
}

internal sealed record AuthKeyMaintenancePreferences(
    int KeyExpirationDays,
    int KeyWarningDays,
    ExtraIamKeyPolicy ExtraIamKeyPolicy);

internal sealed class AppPreferences
{
    [JsonPropertyName("sessionDurationSeconds")]
    public int SessionDurationSeconds { get; set; } = MfaConstants.DefaultSessionDurationSeconds;

    [JsonPropertyName("awsKeyExpirationDays")]
    public int AwsKeyExpirationDays { get; set; } = 365;

    [JsonPropertyName("awsKeyWarningDays")]
    public int AwsKeyWarningDays { get; set; } = 30;

    [JsonPropertyName("extraIamKeyPolicy")]
    public ExtraIamKeyPolicy ExtraIamKeyPolicy { get; set; } = ExtraIamKeyPolicy.Prompt;

    [JsonPropertyName("notificationsEnabled")]
    public bool NotificationsEnabled { get; set; } = true;

    [JsonPropertyName("notificationsLeadMinutes")]
    public int NotificationsLeadMinutes { get; set; } = 15;

    /// <summary>When true, opens the MFA dialog as soon as a session is observed expired.</summary>
    [JsonPropertyName("autoSignInOnExpire")]
    public bool AutoSignInOnExpire { get; set; } = false;

    /// <summary>
    /// Flips to <c>true</c> after the very first launch on this user account. Used to
    /// gate one-time bootstrap actions like enabling "Open at Login" by default — once
    /// set, subsequent launches respect whatever the user picked manually.
    /// </summary>
    [JsonPropertyName("firstRunCompleted")]
    public bool FirstRunCompleted { get; set; } = false;

    /// <summary>Per-profile identity / key-age cache; never stores secrets.</summary>
    [JsonPropertyName("profileMetadata")]
    public Dictionary<string, ProfileMetadata> ProfileMetadata { get; set; } = new(StringComparer.Ordinal);

    /// <summary>Dedup keys for already-delivered notifications (`kind#profile#expirationEpoch`).</summary>
    [JsonPropertyName("notificationsDelivered")]
    public List<string> NotificationsDelivered { get; set; } = new();

    /// <summary>Per-profile timestamp of the last "rotation required" notice (24h debounce).</summary>
    [JsonPropertyName("notificationsRotationStamps")]
    public Dictionary<string, DateTime> NotificationsRotationStamps { get; set; } = new(StringComparer.Ordinal);
}

internal static class AppPreferenceStorage
{
    /// <summary>STS <c>GetSessionToken</c> upper bound used by this app (matches common IAM MFA limits).</summary>
    public const int SessionDurationMin = 900;
    public const int SessionDurationMax = 129_000;

    /// <summary>IAM access-key age threshold for rotation prompts.</summary>
    public const int KeyExpirationMinDays = 1;
    public const int KeyExpirationMaxDays = 365;

    /// <summary>Minutes before expiration for the "expiring soon" notification.</summary>
    public const int NotificationsLeadMinutesMin = 1;
    public const int NotificationsLeadMinutesMax = 120;

    private static string SettingsPath => Path.Combine(MfaConstants.AppDataDirectory(), "settings.json");

    private static readonly JsonSerializerOptions JsonOpts = new()
    {
        WriteIndented = true,
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
        Converters = { new JsonStringEnumConverter() },
    };

    public static AppPreferences Load()
    {
        try
        {
            if (!File.Exists(SettingsPath))
            {
                return SeedFromEnvironment(new AppPreferences());
            }
            var json = File.ReadAllText(SettingsPath);
            var prefs = JsonSerializer.Deserialize<AppPreferences>(json, JsonOpts) ?? new AppPreferences();
            prefs.SessionDurationSeconds = ClampSessionDuration(prefs.SessionDurationSeconds);
            prefs.AwsKeyExpirationDays = ClampKeyExpirationDays(prefs.AwsKeyExpirationDays);
            prefs.AwsKeyWarningDays = Math.Max(1, prefs.AwsKeyWarningDays);
            prefs.NotificationsLeadMinutes = ClampNotificationsLeadMinutes(prefs.NotificationsLeadMinutes);
            prefs.ProfileMetadata ??= new Dictionary<string, ProfileMetadata>(StringComparer.Ordinal);
            prefs.NotificationsDelivered ??= new List<string>();
            prefs.NotificationsRotationStamps ??= new Dictionary<string, DateTime>(StringComparer.Ordinal);
            return prefs;
        }
        catch (Exception ex)
        {
            AppLogger.Warning($"Could not read settings.json — using defaults: {ex.Message}");
            return SeedFromEnvironment(new AppPreferences());
        }
    }

    public static void Save(AppPreferences prefs)
    {
        try
        {
            var json = JsonSerializer.Serialize(prefs, JsonOpts);
            File.WriteAllText(SettingsPath, json);
        }
        catch (Exception ex)
        {
            AppLogger.Error($"Could not write settings.json: {ex.Message}");
        }
    }

    public static int ClampSessionDuration(int raw) => Math.Min(Math.Max(raw, SessionDurationMin), SessionDurationMax);

    public static int ClampKeyExpirationDays(int raw) => Math.Min(Math.Max(raw, KeyExpirationMinDays), KeyExpirationMaxDays);

    public static int ClampNotificationsLeadMinutes(int raw) => Math.Min(Math.Max(raw, NotificationsLeadMinutesMin), NotificationsLeadMinutesMax);

    private static AppPreferences SeedFromEnvironment(AppPreferences prefs)
    {
        var envExp = Environment.GetEnvironmentVariable("AWS_KEY_EXPIRATION_DAYS");
        if (int.TryParse(envExp, out var expDays) && expDays > 0)
        {
            prefs.AwsKeyExpirationDays = ClampKeyExpirationDays(expDays);
        }
        var envWarn = Environment.GetEnvironmentVariable("AWS_KEY_WARNING_DAYS");
        if (int.TryParse(envWarn, out var warnDays) && warnDays > 0)
        {
            prefs.AwsKeyWarningDays = warnDays;
        }
        return prefs;
    }
}
