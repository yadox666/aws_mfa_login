using System;
using System.Text.Json.Serialization;

namespace AWSMFALogin.Sources;

/// <summary>
/// Per-profile identity + key-age info shown at the top of the tray submenu.
/// Cached to <c>%LOCALAPPDATA%\AWSMFALogin\settings.json</c>; never holds secrets.
/// </summary>
internal sealed class ProfileMetadata
{
    [JsonPropertyName("accountId")]
    public string? AccountId { get; set; }

    [JsonPropertyName("userName")]
    public string? UserName { get; set; }

    /// <summary>Long-term IAM access key id used by this profile (display only).</summary>
    [JsonPropertyName("accessKeyId")]
    public string? AccessKeyId { get; set; }

    [JsonPropertyName("keyCreatedAtUtc")]
    public DateTime? KeyCreatedAtUtc { get; set; }

    /// <summary>Last time we successfully refreshed any of the above.</summary>
    [JsonPropertyName("lastFetchedUtc")]
    public DateTime? LastFetchedUtc { get; set; }

    [JsonIgnore]
    public int? KeyAgeDays
    {
        get
        {
            if (KeyCreatedAtUtc is not DateTime created) return null;
            var days = (int)Math.Floor((DateTime.UtcNow - created).TotalDays);
            return Math.Max(0, days);
        }
    }
}
