using System;
using System.Linq;
using System.Threading.Tasks;
using Amazon;
using Amazon.IdentityManagement;
using Amazon.IdentityManagement.Model;
using Amazon.Runtime;
using Amazon.SecurityToken;
using Amazon.SecurityToken.Model;

namespace AWSMFALogin.Sources;

internal static class AwsCloudCalls
{
    private static RegionEndpoint ResolveRegion(string region)
    {
        try
        {
            return RegionEndpoint.GetBySystemName(region);
        }
        catch
        {
            return RegionEndpoint.USEast1;
        }
    }

    public static async Task<MfaTemporaryCredentials> GetSessionTokenAsync(
        string region,
        string accessKeyId,
        string secretAccessKey,
        int durationSeconds,
        string serialNumber,
        string tokenCode)
    {
        var credentials = new BasicAWSCredentials(accessKeyId, secretAccessKey);
        using var sts = new AmazonSecurityTokenServiceClient(credentials, ResolveRegion(region));
        var response = await sts.GetSessionTokenAsync(new GetSessionTokenRequest
        {
            DurationSeconds = durationSeconds,
            SerialNumber = serialNumber,
            TokenCode = tokenCode,
        }).ConfigureAwait(false);

        var c = response.Credentials ?? throw new InvalidOperationException("AWS returned an incomplete credential response.");
        return new MfaTemporaryCredentials(
            c.AccessKeyId,
            c.SecretAccessKey,
            c.SessionToken,
            c.Expiration);
    }

    public static async Task<string> CallerSummaryAsync(
        string region,
        string accessKeyId,
        string secretAccessKey,
        string sessionToken)
    {
        var credentials = new SessionAWSCredentials(accessKeyId, secretAccessKey, sessionToken);
        using var sts = new AmazonSecurityTokenServiceClient(credentials, ResolveRegion(region));
        var response = await sts.GetCallerIdentityAsync(new GetCallerIdentityRequest()).ConfigureAwait(false);
        var account = string.IsNullOrEmpty(response.Account) ? "unknown" : response.Account;
        var arn = response.Arn ?? string.Empty;
        var user = ExtractUsername(arn);
        return $"{user} · Account {account}";
    }

    /// <summary>
    /// Construct an IAM client bound to the MFA session credentials. Caller must dispose.
    /// </summary>
    public static AmazonIdentityManagementServiceClient CreateIamClient(
        string accessKeyId,
        string secretAccessKey,
        string sessionToken)
    {
        var credentials = new SessionAWSCredentials(accessKeyId, secretAccessKey, sessionToken);
        // IAM is a global service; the SDK still wants a region.
        return new AmazonIdentityManagementServiceClient(credentials, RegionEndpoint.USEast1);
    }

    private static string ExtractUsername(string arn)
    {
        if (string.IsNullOrEmpty(arn)) return "unknown";
        var userIdx = arn.IndexOf(":user/", StringComparison.Ordinal);
        if (userIdx >= 0) return arn.Substring(userIdx + ":user/".Length);
        var roleIdx = arn.IndexOf(":assumed-role/", StringComparison.Ordinal);
        if (roleIdx >= 0)
        {
            var rest = arn.Substring(roleIdx + ":assumed-role/".Length);
            var slash = rest.IndexOf('/');
            return slash >= 0 ? rest.Substring(0, slash) : rest;
        }
        if (arn.Contains("arn:aws:sts::", StringComparison.Ordinal))
        {
            var slash = arn.LastIndexOf('/');
            return slash >= 0 ? arn.Substring(slash + 1) : arn;
        }
        return arn;
    }

    /// <summary>
    /// Best-effort identity + access-key age lookup for the menu header. Always tries
    /// <c>STS:GetCallerIdentity</c> (no MFA needed with valid long-term keys); then attempts
    /// <c>IAM:ListAccessKeys</c> to find the create date of <paramref name="currentAccessKeyId"/>.
    /// IAM listing failures are common when the user policy requires MFA — in that case
    /// account/user are still returned, just without key-age information.
    /// </summary>
    public static async Task<ProfileMetadata> FetchProfileMetadataAsync(
        string region,
        string accessKeyId,
        string secretAccessKey,
        string? sessionToken,
        string currentAccessKeyId)
    {
        AWSCredentials credentials = string.IsNullOrEmpty(sessionToken)
            ? new BasicAWSCredentials(accessKeyId, secretAccessKey)
            : new SessionAWSCredentials(accessKeyId, secretAccessKey, sessionToken);

        var meta = new ProfileMetadata();
        try
        {
            using var sts = new AmazonSecurityTokenServiceClient(credentials, ResolveRegion(region));
            var ident = await sts.GetCallerIdentityAsync(new GetCallerIdentityRequest()).ConfigureAwait(false);
            meta.AccountId = ident.Account;
            if (!string.IsNullOrEmpty(ident.Arn))
            {
                meta.UserName = ExtractUsername(ident.Arn);
            }
        }
        catch (Exception ex)
        {
            AppLogger.Debug($"metadata: STS GetCallerIdentity failed: {ex.Message}");
        }

        try
        {
            // IAM is global but the SDK still wants a region; long-term creds rarely have IAM permission
            // when the policy requires MFA — the failure is expected and silently downgraded.
            using var iam = new AmazonIdentityManagementServiceClient(credentials, RegionEndpoint.USEast1);
            var listed = await iam.ListAccessKeysAsync(new ListAccessKeysRequest()).ConfigureAwait(false);
            var match = listed.AccessKeyMetadata?.FirstOrDefault(k => k.AccessKeyId == currentAccessKeyId)
                        ?? listed.AccessKeyMetadata?.FirstOrDefault();
            if (match is not null)
            {
                meta.AccessKeyId = match.AccessKeyId;
                meta.KeyCreatedAtUtc = match.CreateDate == default
                    ? null
                    : match.CreateDate.ToUniversalTime();
                if (string.IsNullOrEmpty(meta.UserName)) meta.UserName = match.UserName;
            }
        }
        catch (Exception ex)
        {
            AppLogger.Debug($"metadata: IAM ListAccessKeys failed (often MFA-required): {ex.Message}");
        }

        meta.LastFetchedUtc = DateTime.UtcNow;
        return meta;
    }

    public static bool IsLikelyMfaTokenFailure(Exception error)
    {
        var text = error.ToString();
        return text.Contains("AccessDenied", StringComparison.OrdinalIgnoreCase)
            || text.Contains("InvalidIdentityToken", StringComparison.OrdinalIgnoreCase)
            || text.Contains("ValidationError", StringComparison.OrdinalIgnoreCase)
            || text.Contains("MultiFactorAuthentication", StringComparison.OrdinalIgnoreCase);
    }

    /// <summary>
    /// Outcome of <see cref="ListMfaDevicesForCallerAsync"/>. Distinguishing
    /// AccessDenied / MFA-required from generic transport failures lets the
    /// orchestrator fall back to the manual ARN prompt with a precise hint.
    /// </summary>
    public sealed class ListMfaDevicesException : Exception
    {
        public bool IsAccessDenied { get; }
        public ListMfaDevicesException(string message, bool accessDenied, Exception? inner = null)
            : base(message, inner)
        {
            IsAccessDenied = accessDenied;
        }
    }

    /// <summary>
    /// Auto-discover the calling IAM user's MFA devices using long-term keys.
    /// Empty <c>UserName</c> on the request → IAM infers the caller from the credentials,
    /// which is exactly what we want. The AWS-recommended IAM template grants
    /// <c>iam:ListMFADevices</c> without MFA so users can bootstrap their own MFA from
    /// the console; when that holds (the common case) we can skip asking the user for
    /// the ARN entirely. On AccessDenied the orchestrator falls back to the manual
    /// prompt.
    /// </summary>
    public static async Task<List<string>> ListMfaDevicesForCallerAsync(
        string accessKeyId,
        string secretAccessKey)
    {
        var credentials = new BasicAWSCredentials(accessKeyId, secretAccessKey);
        // IAM is global; SDK still wants a region, us-east-1 matches the existing
        // CreateIamClient factory.
        using var iam = new AmazonIdentityManagementServiceClient(credentials, RegionEndpoint.USEast1);
        try
        {
            var resp = await iam.ListMFADevicesAsync(new ListMFADevicesRequest()).ConfigureAwait(false);
            var serials = new List<string>(resp.MFADevices?.Count ?? 0);
            if (resp.MFADevices is not null)
            {
                foreach (var d in resp.MFADevices)
                {
                    var s = d.SerialNumber?.Trim();
                    if (!string.IsNullOrEmpty(s)) serials.Add(s);
                }
            }
            return serials;
        }
        catch (Exception ex)
        {
            var text = ex.ToString();
            var denied = text.Contains("AccessDenied", StringComparison.OrdinalIgnoreCase)
                || text.Contains("ExplicitDeny", StringComparison.OrdinalIgnoreCase)
                || text.Contains("MultiFactorAuthentication", StringComparison.OrdinalIgnoreCase)
                || text.Contains("MultiFactorAuthRequired", StringComparison.OrdinalIgnoreCase);
            throw new ListMfaDevicesException(ex.Message, denied, ex);
        }
    }
}
