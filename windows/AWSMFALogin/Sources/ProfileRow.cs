using System;
using System.Drawing;

namespace AWSMFALogin.Sources;

internal enum SessionBucket
{
    Active,
    Expired,
    NeedsSignIn,
}

/// <summary>
/// Snapshot of a single long-term profile shown in the tray menu.
/// </summary>
internal sealed record ProfileRow(string LongTermName, bool SessionValid, DateTime? Expiration)
{
    public string DisplayName => ProfileNaming.DisplayName(LongTermName);

    public SessionBucket Bucket
    {
        get
        {
            if (SessionValid) return SessionBucket.Active;
            if (Expiration is not null) return SessionBucket.Expired;
            return SessionBucket.NeedsSignIn;
        }
    }

    public string StatusLabel
    {
        get
        {
            if (SessionValid && Expiration is { } exp)
            {
                var secs = (int)Math.Max(0, (exp - DateTime.UtcNow).TotalSeconds);
                var h = secs / 3600;
                var m = (secs % 3600) / 60;
                return $"Signed in · {h}h {m}m left";
            }
            if (!SessionValid && Expiration is not null) return "Session expired — sign in again";
            return "Not signed in — MFA session missing";
        }
    }

    public Color StatusColor => Bucket switch
    {
        SessionBucket.Active => Color.FromArgb(40, 167, 69),
        SessionBucket.Expired => Color.FromArgb(255, 149, 0),
        _ => Color.FromArgb(150, 150, 150),
    };
}
