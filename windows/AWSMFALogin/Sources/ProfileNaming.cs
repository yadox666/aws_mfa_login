namespace AWSMFALogin.Sources;

internal static class ProfileNaming
{
    public static string DisplayName(string longTermProfile)
    {
        return longTermProfile.EndsWith(MfaConstants.LongTermSuffix, System.StringComparison.Ordinal)
            ? longTermProfile.Substring(0, longTermProfile.Length - MfaConstants.LongTermSuffix.Length)
            : longTermProfile;
    }

    public static string LongTermName(string displayName)
    {
        return displayName.EndsWith(MfaConstants.LongTermSuffix, System.StringComparison.Ordinal)
            ? displayName
            : displayName + MfaConstants.LongTermSuffix;
    }

    /// <summary>
    /// ~/.aws/config section header for a long-term profile name. The default profile is
    /// just <c>default</c>; everything else is prefixed with <c>profile </c>.
    /// </summary>
    public static string ConfigSectionName(string profile)
    {
        return profile == "default" ? "default" : $"profile {profile}";
    }
}
