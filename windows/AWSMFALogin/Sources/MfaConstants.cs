using System;
using System.IO;

namespace AWSMFALogin.Sources;

internal static class MfaConstants
{
    public const string LongTermSuffix = "-long-term";
    public const int DefaultSessionDurationSeconds = 43_200;
    public const int MfaTokenLength = 6;
    public const int MfaMaxAttempts = 3;

    /// <summary>
    /// Display name shown in the tray tooltip.
    /// </summary>
    public const string AppDisplayName = "AWS MFA Login";

    /// <summary>
    /// Sentinel strings written into a freshly created <c>~/.aws/credentials</c>. The
    /// orchestrator refuses to sign in any profile whose <c>aws_access_key_id</c>,
    /// <c>aws_secret_access_key</c>, <c>mfa_serial</c> or <c>aws_mfa_device</c> still
    /// equals one of these placeholders, so the app never sends bogus values to STS.
    /// </summary>
    public static class CredentialPlaceholders
    {
        public const string AccessKeyId = "AKIA_KEY_HERE";
        public const string SecretAccessKey = "YOUR_SECRET_HERE";
        public const string MfaDevice = "MFA_ARN_HERE";

        public static readonly string[] All = { AccessKeyId, SecretAccessKey, MfaDevice };
    }

    /// <summary>
    /// Boilerplate written when the user picks "Edit credentials file" and the file
    /// doesn't exist yet. Mirrors the standard <c>aws configure</c> layout but uses
    /// the <c>-long-term</c> suffix this app expects, with explicit placeholders so
    /// we can detect "still needs editing" later.
    /// </summary>
    public static readonly string CredentialsTemplate = string.Join('\n', new[]
    {
        "[san-stg-long-term]",
        $"aws_access_key_id = {CredentialPlaceholders.AccessKeyId}",
        $"aws_secret_access_key = {CredentialPlaceholders.SecretAccessKey}",
        $"aws_mfa_device = {CredentialPlaceholders.MfaDevice}",
        "",
    });

    private static string Home => Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);

    public static string AwsCredentialsPath => Path.Combine(Home, ".aws", "credentials");
    public static string AwsConfigPath => Path.Combine(Home, ".aws", "config");
    public static string DeactivatedCredentialsPath => Path.Combine(Home, ".aws", "credentials.deactivated");

    /// <summary>
    /// %LOCALAPPDATA%\AWSMFALogin\logs (created lazily).
    /// </summary>
    public static string LogDirectory()
    {
        var localAppData = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        var dir = Path.Combine(localAppData, "AWSMFALogin", "logs");
        Directory.CreateDirectory(dir);
        return dir;
    }

    /// <summary>
    /// %LOCALAPPDATA%\AWSMFALogin (created lazily) — host for settings.json.
    /// </summary>
    public static string AppDataDirectory()
    {
        var localAppData = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        var dir = Path.Combine(localAppData, "AWSMFALogin");
        Directory.CreateDirectory(dir);
        return dir;
    }
}
