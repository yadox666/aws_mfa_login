using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Threading.Tasks;
using Amazon.IdentityManagement;
using Amazon.IdentityManagement.Model;
using AWSMFALogin.Views;

namespace AWSMFALogin.Sources;

internal abstract record AuthFlowResult
{
    public sealed record Authenticated(string Summary) : AuthFlowResult;
    public sealed record SkippedValid : AuthFlowResult;
    public sealed record SkippedUser : AuthFlowResult;
    public sealed record Failed(string Message) : AuthFlowResult;
}

/// <summary>
/// Mirrors the Python and macOS Swift orchestration: MFA session → caller identity →
/// key age check → optional rotation → extra-key clean-up.
/// </summary>
internal sealed class AuthenticationOrchestrator
{
    /// <summary>Optional callback for non-blocking informational toasts (e.g. key deleted).</summary>
    public Action<string, string>? InfoNotifier { get; set; }

    public async Task<AuthFlowResult> AuthenticateProfileAsync(
        string longTermProfile,
        bool force,
        int durationSeconds,
        bool allowSkip,
        AuthKeyMaintenancePreferences keyMaintenance)
    {
        if (!File.Exists(MfaConstants.AwsCredentialsPath))
        {
            return new AuthFlowResult.Failed("~/.aws/credentials was not found.");
        }

        try
        {
            var credentialsIni = AwsIniFile.Load(MfaConstants.AwsCredentialsPath);
            var configIni = AwsIniFile.Load(MfaConstants.AwsConfigPath);
            var displayName = ProfileNaming.DisplayName(longTermProfile);

            // Refuse to call STS with the boilerplate placeholders we wrote when the
            // user chose "Settings → Edit credentials file" on a fresh install.
            // Otherwise we'd ship literal "AKIA_KEY_HERE" to AWS and leak a confusing
            // access-denied error path.
            if (AwsCredentialLogic.HasPlaceholderValues(longTermProfile, credentialsIni, configIni))
            {
                AppLogger.Warning($"Refusing sign-in for {displayName}: placeholder credentials still present.");
                return new AuthFlowResult.Failed(
                    $"Profile {displayName} still has placeholder credentials. Choose Settings → Edit credentials file and replace AKIA_KEY_HERE / YOUR_SECRET_HERE / MFA_ARN_HERE with real values.");
            }

            var (valid, expiration) = AwsCredentialLogic.SessionValidity(longTermProfile, credentialsIni);
            if (valid && !force)
            {
                AppLogger.Info($"Session still valid for {displayName} {RemainingPhrase(expiration)}");
                return new AuthFlowResult.SkippedValid();
            }

            var mfaSerial = AwsCredentialLogic.MfaSerial(longTermProfile, configIni, credentialsIni);

            var akidBase = AwsCredentialLogic.AccessKeyId(longTermProfile, credentialsIni);
            var secretBase = AwsCredentialLogic.SecretAccessKey(longTermProfile, credentialsIni);
            if (string.IsNullOrEmpty(akidBase) || string.IsNullOrEmpty(secretBase))
            {
                return new AuthFlowResult.Failed($"Long-term keys are incomplete for {displayName}.");
            }

            var region = AwsCredentialLogic.ResolveRegion(longTermProfile, configIni);

            // Auto-discover the MFA device serial when it's not yet in
            // ~/.aws/{credentials,config}. The AWS-recommended IAM template grants
            // `iam:ListMFADevices` without MFA so users can bootstrap themselves; in
            // restrictive environments we fall back to a manual paste-the-ARN prompt.
            if (string.IsNullOrEmpty(mfaSerial))
            {
                var discovered = await AutoDiscoverMfaSerialAsync(
                    accessKeyId: akidBase!,
                    secretAccessKey: secretBase!,
                    profileDisplay: displayName).ConfigureAwait(false);
                switch (discovered.Outcome)
                {
                    case DiscoveryOutcome.Picked:
                        try
                        {
                            AwsCredentialLogic.PersistMfaSerial(longTermProfile, discovered.Serial!, credentialsIni);
                            AppLogger.Info($"Auto-discovered MFA serial for {displayName} and cached in ~/.aws/credentials");
                        }
                        catch (Exception ex)
                        {
                            // Caching is best-effort: sign-in still works for this run.
                            AppLogger.Warning($"Could not persist mfa_serial for {displayName}: {ex.Message}");
                        }
                        mfaSerial = discovered.Serial;
                        break;
                    case DiscoveryOutcome.Cancelled:
                        return new AuthFlowResult.Failed("Sign-in cancelled.");
                    case DiscoveryOutcome.NoDevices:
                        return new AuthFlowResult.Failed(
                            "No MFA devices are registered for this IAM user. Enable MFA in the AWS console (Security credentials → MFA) and try again.");
                    case DiscoveryOutcome.NoTotpDevices:
                        var kindsLabel = discovered.DroppedKinds is { Count: > 0 }
                            ? string.Join(", ", discovered.DroppedKinds)
                            : "non-TOTP MFA";
                        return new AuthFlowResult.Failed(
                            $"Only {kindsLabel} is registered for {displayName}. This app needs a TOTP virtual / hardware MFA. " +
                            "Add one in the AWS console (Security credentials → MFA → Authenticator app) and try again.");
                }
            }

            // Validate any pre-existing serial that came from the INI file. A user who
            // hand-edited %USERPROFILE%\.aws\{credentials,config} may have pasted a U2F /
            // WebAuthn ARN there; the STS call would only fail later with a generic
            // InvalidToken error. Reject up front with a clear message.
            if (!string.IsNullOrEmpty(mfaSerial) && !AwsCredentialLogic.IsTotpCompatibleMfaSerial(mfaSerial))
            {
                var kind = AwsCredentialLogic.NonTotpMfaKind(mfaSerial) ?? "non-TOTP";
                return new AuthFlowResult.Failed(
                    $"{displayName} has a {kind} configured (`{mfaSerial}`). " +
                    "Only TOTP virtual / hardware MFA is supported. Replace `aws_mfa_device` in %USERPROFILE%\\.aws\\credentials " +
                    "with a `mfa/` ARN, or remove it and we'll auto-discover one.");
            }

            if (string.IsNullOrEmpty(mfaSerial))
            {
                return new AuthFlowResult.Failed("MFA device ARN is required.");
            }
            // Account ID is parsed from the MFA serial (`arn:aws:iam::ACCT:mfa/...`).
            // Authenticator apps often label TOTP entries with only the account number,
            // so surfacing it in the prompt helps users find the right entry quickly.
            var accountId = AwsCredentialLogic.AccountIdFromMfaSerial(mfaSerial!);

            MfaTemporaryCredentials? sts = null;
            for (int attempt = 1; attempt <= MfaConstants.MfaMaxAttempts; attempt++)
            {
                var outcome = await UiPrompts.PromptForMfaCodeAsync(
                    profileDisplay: displayName,
                    accountId: accountId,
                    attempt: attempt,
                    maxAttempts: MfaConstants.MfaMaxAttempts,
                    allowSkip: allowSkip && attempt == 1,
                    durationSeconds: durationSeconds).ConfigureAwait(false);

                switch (outcome.Kind)
                {
                    case MfaCodeOutcomeKind.Skipped:
                        AppLogger.Warning($"Skipped MFA for {displayName}");
                        return new AuthFlowResult.SkippedUser();
                    case MfaCodeOutcomeKind.Cancelled:
                        return new AuthFlowResult.Failed("Cancelled.");
                    case MfaCodeOutcomeKind.Submitted:
                        var trimmed = (outcome.Code ?? string.Empty).Trim();
                        if (trimmed.Length != MfaConstants.MfaTokenLength || !trimmed.All(char.IsDigit))
                        {
                            await UiPrompts.ShowInformativeAsync(
                                "Invalid code",
                                $"Enter the {MfaConstants.MfaTokenLength}-digit code from your authenticator app.").ConfigureAwait(false);
                            continue;
                        }

                        try
                        {
                            sts = await AwsCloudCalls.GetSessionTokenAsync(
                                region, akidBase, secretBase, durationSeconds, mfaSerial, trimmed).ConfigureAwait(false);
                            attempt = MfaConstants.MfaMaxAttempts + 1; // break loop
                        }
                        catch (Exception ex)
                        {
                            AppLogger.Debug($"STS attempt {attempt} failed: {ex}");
                            if (AwsCloudCalls.IsLikelyMfaTokenFailure(ex) && attempt < MfaConstants.MfaMaxAttempts)
                            {
                                await UiPrompts.ShowInformativeAsync(
                                    "Code not accepted",
                                    $"Check your MFA code and try again ({attempt} of {MfaConstants.MfaMaxAttempts}).").ConfigureAwait(false);
                                continue;
                            }
                            if (attempt >= MfaConstants.MfaMaxAttempts)
                            {
                                return new AuthFlowResult.Failed("MFA authentication failed.");
                            }
                            return new AuthFlowResult.Failed(ex.Message);
                        }
                        break;
                }
            }

            if (sts is not MfaTemporaryCredentials fresh)
            {
                return new AuthFlowResult.Failed("AWS returned an incomplete credential response.");
            }

            AwsCredentialLogic.MergeMfaSession(credentialsIni, longTermProfile, fresh);
            AppLogger.Info($"Authenticated {displayName}");

            string summary = $"Signed in as {displayName}.";
            try
            {
                summary = await AwsCloudCalls.CallerSummaryAsync(
                    region, fresh.AccessKeyId, fresh.SecretAccessKey, fresh.SessionToken).ConfigureAwait(false);
                AppLogger.Info($"Caller identity: {summary}");
            }
            catch (Exception ex)
            {
                AppLogger.Warning($"Could not fetch session info: {ex.Message}");
            }

            await RunKeyMaintenanceAsync(
                fresh.AccessKeyId, fresh.SecretAccessKey, fresh.SessionToken,
                longTermProfile, keyMaintenance).ConfigureAwait(false);

            return new AuthFlowResult.Authenticated(summary);
        }
        catch (Exception ex)
        {
            AppLogger.Error($"AuthenticateProfile error: {ex.Message}");
            return new AuthFlowResult.Failed(ex.Message);
        }
    }

    private static string RemainingPhrase(DateTime? expiration)
    {
        if (expiration is null) return string.Empty;
        var secs = (int)Math.Max(0, (expiration.Value - DateTime.UtcNow).TotalSeconds);
        var h = secs / 3600;
        var m = (secs % 3600) / 60;
        return $"{h}h {m}m remaining";
    }

    private async Task RunKeyMaintenanceAsync(
        string sessionAccessKeyId,
        string sessionSecret,
        string sessionToken,
        string longTermProfile,
        AuthKeyMaintenancePreferences prefs)
    {
        AwsIniFile credentialsIni;
        try
        {
            credentialsIni = AwsIniFile.Load(MfaConstants.AwsCredentialsPath);
        }
        catch (Exception ex)
        {
            AppLogger.Warning($"Could not reload ~/.aws/credentials for key checks: {ex.Message}");
            return;
        }

        var displayName = ProfileNaming.DisplayName(longTermProfile);
        var keyInUse = AwsCredentialLogic.AccessKeyId(longTermProfile, credentialsIni) ?? string.Empty;

        using var iam = AwsCloudCalls.CreateIamClient(sessionAccessKeyId, sessionSecret, sessionToken);

        ListAccessKeysResponse listed;
        try
        {
            listed = await iam.ListAccessKeysAsync(new ListAccessKeysRequest()).ConfigureAwait(false);
        }
        catch (Exception ex)
        {
            AppLogger.Warning($"Could not check access key age: {ex.Message}");
            return;
        }

        var meta = listed.AccessKeyMetadata ?? new List<AccessKeyMetadata>();
        var extras = meta.Where(k => k.AccessKeyId != keyInUse).ToList();

        if (meta.Count > 1)
        {
            var lines = string.Join("\n", extras.Select(k =>
            {
                var status = k.Status == StatusType.Inactive ? "Deactivated" : k.Status?.Value ?? "Active";
                return $"• {k.AccessKeyId} ({status})";
            }));
            await UiPrompts.ShowInformativeAsync(
                "Multiple access keys",
                $"Only one active key is recommended.\nCurrent key in use:\n{keyInUse}\n\nExtra keys:\n{lines}").ConfigureAwait(false);

            foreach (var key in extras)
            {
                if (string.IsNullOrEmpty(key.AccessKeyId)) continue;
                var isDeactivated = key.Status == StatusType.Inactive;
                var statusText = isDeactivated ? "Deactivated" : key.Status?.Value ?? "Active";
                ExtraKeyChoice choice = prefs.ExtraIamKeyPolicy switch
                {
                    ExtraIamKeyPolicy.Prompt => await UiPrompts.PromptExtraKeyActionAsync(key.AccessKeyId, statusText, isDeactivated).ConfigureAwait(false),
                    // Already inactive — don't re-issue an IAM no-op or pop "Already deactivated".
                    ExtraIamKeyPolicy.Deactivate => isDeactivated ? ExtraKeyChoice.Skip : ExtraKeyChoice.Deactivate,
                    ExtraIamKeyPolicy.Delete => ExtraKeyChoice.Delete,
                    _ => ExtraKeyChoice.Skip,
                };

                switch (choice)
                {
                    case ExtraKeyChoice.Skip:
                        continue;
                    case ExtraKeyChoice.Delete:
                        try
                        {
                            await iam.DeleteAccessKeyAsync(new DeleteAccessKeyRequest { AccessKeyId = key.AccessKeyId }).ConfigureAwait(false);
                            AppLogger.Info($"Deleted access key {key.AccessKeyId}");
                            NotifyInfo("Key deleted", key.AccessKeyId);
                        }
                        catch (Exception ex)
                        {
                            await UiPrompts.ShowInformativeAsync("Delete failed", ex.Message).ConfigureAwait(false);
                        }
                        break;
                    case ExtraKeyChoice.Deactivate:
                        if (key.Status == StatusType.Inactive)
                        {
                            await UiPrompts.ShowInformativeAsync("Already deactivated", key.AccessKeyId).ConfigureAwait(false);
                            continue;
                        }
                        var ok = await UiPrompts.ConfirmDangerAsync(
                            "Deactivate key?",
                            $"Deactivate {key.AccessKeyId}? You can re-activate it in the AWS console if needed.",
                            "Deactivate").ConfigureAwait(false);
                        if (!ok) continue;
                        try
                        {
                            await iam.UpdateAccessKeyAsync(new UpdateAccessKeyRequest
                            {
                                AccessKeyId = key.AccessKeyId,
                                Status = StatusType.Inactive,
                            }).ConfigureAwait(false);
                            AppLogger.Info($"Deactivated access key {key.AccessKeyId}");
                            await UiPrompts.ShowInformativeAsync("Key deactivated", key.AccessKeyId).ConfigureAwait(false);
                        }
                        catch (Exception ex)
                        {
                            await UiPrompts.ShowInformativeAsync("Deactivate failed", ex.Message).ConfigureAwait(false);
                        }
                        break;
                }
            }
        }

        var match = meta.FirstOrDefault(k => k.AccessKeyId == keyInUse);
        if (match is null || match.CreateDate == default)
        {
            AppLogger.Debug($"Access key {keyInUse} not listed by IAM");
            return;
        }

        var ageDays = Math.Max(0, (int)(DateTime.UtcNow - match.CreateDate.ToUniversalTime()).TotalDays);
        var limit = prefs.KeyExpirationDays;
        var warn = prefs.KeyWarningDays;
        var daysLeft = limit - ageDays;

        if (ageDays >= limit || daysLeft <= warn)
        {
            var urgent = ageDays >= limit;
            string retireSummary = prefs.ExtraIamKeyPolicy switch
            {
                ExtraIamKeyPolicy.Prompt => "prompt about the previous key (deactivate, delete, or skip), matching your Extra IAM keys preference",
                ExtraIamKeyPolicy.Deactivate => "deactivate the previous key after confirmation (Extra IAM keys preference)",
                ExtraIamKeyPolicy.Delete => "offer to delete the previous key after confirmation (Extra IAM keys preference)",
                _ => "skip the previous key cleanup",
            };
            var rotate = await UiPrompts.ConfirmDangerAsync(
                urgent ? "Key rotation required" : "Key rotation recommended",
                $"Profile: {displayName}\n" +
                $"Current key: {keyInUse}\n" +
                $"Key age: {ageDays} days (policy limit {limit} days)\n\n" +
                $"This will create a new key, update %USERPROFILE%\\.aws\\credentials, {retireSummary}, " +
                "and back up the old secret to %USERPROFILE%\\.aws\\credentials.deactivated.",
                urgent ? "Rotate Now" : "Rotate Key",
                "Not Now").ConfigureAwait(false);

            if (rotate)
            {
                await RotateAccessKeyAsync(iam, longTermProfile, keyInUse, prefs.ExtraIamKeyPolicy).ConfigureAwait(false);
            }
        }
        else
        {
            AppLogger.Info($"Access key age: {ageDays} days");
        }
    }

    private async Task RotateAccessKeyAsync(
        IAmazonIdentityManagementService iam,
        string longTermProfile,
        string oldAccessKeyId,
        ExtraIamKeyPolicy extraIamKeyPolicy)
    {
        AwsIniFile credentialsIni;
        try
        {
            credentialsIni = AwsIniFile.Load(MfaConstants.AwsCredentialsPath);
        }
        catch
        {
            await UiPrompts.ShowInformativeAsync("Rotation failed", "Could not read ~/.aws/credentials.").ConfigureAwait(false);
            return;
        }

        var displayName = ProfileNaming.DisplayName(longTermProfile);
        try
        {
            var ltKeys = credentialsIni.MergedKeys(longTermProfile);
            var oldSecret = ltKeys.GetValueOrDefault("aws_secret_access_key", string.Empty);
            var preserved = AwsCredentialLogic.PreservedMfaKeys(ltKeys);

            var created = await iam.CreateAccessKeyAsync(new CreateAccessKeyRequest()).ConfigureAwait(false);
            var newKey = created.AccessKey;
            var newId = newKey.AccessKeyId;
            var newSecret = newKey.SecretAccessKey;

            AppLogger.Info($"Created access key {newId.Substring(0, Math.Min(8, newId.Length))}…");

            AwsCredentialLogic.BackupDeactivatedKey(longTermProfile, oldAccessKeyId, oldSecret);

            ltKeys["aws_access_key_id"] = newId;
            ltKeys["aws_secret_access_key"] = newSecret;
            if (preserved is (string field, string value))
            {
                ltKeys[field] = value;
            }
            credentialsIni.SetSection(longTermProfile, ltKeys);
            credentialsIni.SaveAtomic(MfaConstants.AwsCredentialsPath);

            ExtraKeyChoice choice = extraIamKeyPolicy switch
            {
                // Post-rotation: the old key was just used a moment ago, so it's always Active here.
                ExtraIamKeyPolicy.Prompt => await UiPrompts.PromptExtraKeyActionAsync(oldAccessKeyId, "Active", isDeactivated: false).ConfigureAwait(false),
                ExtraIamKeyPolicy.Deactivate => ExtraKeyChoice.Deactivate,
                ExtraIamKeyPolicy.Delete => ExtraKeyChoice.Delete,
                _ => ExtraKeyChoice.Skip,
            };

            switch (choice)
            {
                case ExtraKeyChoice.Skip:
                    AppLogger.Info($"Post-rotation: previous key {oldAccessKeyId} left unchanged (Skip)");
                    await UiPrompts.ShowInformativeAsync(
                        "Rotation complete",
                        $"Profile {displayName} now uses {newId}.\n" +
                        $"Previous access key {oldAccessKeyId} was left unchanged in IAM.\n" +
                        "Its secret was backed up to %USERPROFILE%\\.aws\\credentials.deactivated.").ConfigureAwait(false);
                    break;
                case ExtraKeyChoice.Deactivate:
                    var okDeactivate = await UiPrompts.ConfirmDangerAsync(
                        "Deactivate previous access key?",
                        $"Profile {displayName} now uses {newId}.\nDeactivate {oldAccessKeyId} in IAM?",
                        "Deactivate", "Not Now").ConfigureAwait(false);
                    if (!okDeactivate)
                    {
                        await UiPrompts.ShowInformativeAsync(
                            "Rotation complete",
                            $"Profile {displayName} now uses {newId}.\n" +
                            $"Previous key {oldAccessKeyId} is still active in IAM.\n" +
                            "Its secret was backed up to %USERPROFILE%\\.aws\\credentials.deactivated.").ConfigureAwait(false);
                        return;
                    }
                    try
                    {
                        await iam.UpdateAccessKeyAsync(new UpdateAccessKeyRequest
                        {
                            AccessKeyId = oldAccessKeyId,
                            Status = StatusType.Inactive,
                        }).ConfigureAwait(false);
                        AppLogger.Info($"Deactivated old access key {oldAccessKeyId}");
                        await UiPrompts.ShowInformativeAsync(
                            "Rotation complete",
                            $"Profile {displayName} now uses {newId}.\n" +
                            "The previous key was deactivated and backed up to %USERPROFILE%\\.aws\\credentials.deactivated.").ConfigureAwait(false);
                    }
                    catch (Exception ex)
                    {
                        await UiPrompts.ShowInformativeAsync("Deactivate failed", ex.Message).ConfigureAwait(false);
                    }
                    break;
                case ExtraKeyChoice.Delete:
                    try
                    {
                        await iam.DeleteAccessKeyAsync(new DeleteAccessKeyRequest { AccessKeyId = oldAccessKeyId }).ConfigureAwait(false);
                        AppLogger.Info($"Deleted old access key {oldAccessKeyId}");
                        NotifyInfo(
                            "Rotation complete",
                            $"Profile {displayName} now uses {newId}. The previous key was removed from IAM and backed up to %USERPROFILE%\\.aws\\credentials.deactivated.");
                    }
                    catch (Exception ex)
                    {
                        await UiPrompts.ShowInformativeAsync("Could not delete old key", ex.Message).ConfigureAwait(false);
                        AppLogger.Error($"delete old key after rotation: {ex.Message}");
                    }
                    break;
            }
        }
        catch (Exception ex)
        {
            var desc = ex.ToString();
            if (desc.Contains("LimitExceeded", StringComparison.OrdinalIgnoreCase))
            {
                await UiPrompts.ShowInformativeAsync(
                    "Cannot create another key",
                    "AWS allows two access keys per IAM user. Delete or deactivate an unused key in IAM, then try again.").ConfigureAwait(false);
            }
            else
            {
                await UiPrompts.ShowInformativeAsync("Key rotation failed", ex.Message).ConfigureAwait(false);
            }
            AppLogger.Error($"RotateAccessKey: {ex.Message}");
        }
    }

    private void NotifyInfo(string title, string body) => InfoNotifier?.Invoke(title, body);

    private enum DiscoveryOutcome { Picked, Cancelled, NoDevices, NoTotpDevices }

    private readonly struct DiscoveryResult
    {
        public DiscoveryOutcome Outcome { get; }
        public string? Serial { get; }
        /// <summary>Human-readable kinds of the non-TOTP devices we dropped (only set for <see cref="DiscoveryOutcome.NoTotpDevices"/>).</summary>
        public IReadOnlyList<string>? DroppedKinds { get; }

        public DiscoveryResult(DiscoveryOutcome outcome, string? serial, IReadOnlyList<string>? droppedKinds = null)
        {
            Outcome = outcome;
            Serial = serial;
            DroppedKinds = droppedKinds;
        }
    }

    /// <summary>
    /// Try <c>IAM:ListMFADevices</c> first (the common case: AWS-recommended template
    /// grants it without MFA). On any failure, fall back to the manual ARN paste prompt
    /// with a hint explaining what happened so users in restrictive environments aren't
    /// lost.
    /// </summary>
    private static async Task<DiscoveryResult> AutoDiscoverMfaSerialAsync(
        string accessKeyId,
        string secretAccessKey,
        string profileDisplay)
    {
        try
        {
            var devices = await AwsCloudCalls.ListMfaDevicesForCallerAsync(accessKeyId, secretAccessKey)
                .ConfigureAwait(false);
            if (devices.Count == 0)
            {
                AppLogger.Info($"Auto-discover: IAM:ListMFADevices returned 0 devices for {profileDisplay}.");
                return new DiscoveryResult(DiscoveryOutcome.NoDevices, null);
            }
            // U2F / WebAuthn / SMS devices show up in ListMFADevices but can't be used
            // with `sts:GetSessionToken`. Drop them so we never auto-pick or present a
            // security key as a TOTP option.
            var totp = devices.Where(AwsCredentialLogic.IsTotpCompatibleMfaSerial).ToList();
            var dropped = devices.Where(d => !AwsCredentialLogic.IsTotpCompatibleMfaSerial(d)).ToList();
            if (dropped.Count > 0)
            {
                var kinds = dropped
                    .Select(AwsCredentialLogic.NonTotpMfaKind)
                    .Where(k => !string.IsNullOrEmpty(k))
                    .Cast<string>()
                    .ToList();
                AppLogger.Info($"Auto-discover: dropped {dropped.Count} non-TOTP device(s) for {profileDisplay}: {string.Join(", ", kinds)}");
                if (totp.Count == 0)
                {
                    return new DiscoveryResult(
                        DiscoveryOutcome.NoTotpDevices,
                        null,
                        kinds.Count == 0 ? new[] { "non-TOTP MFA" } : kinds);
                }
            }
            if (totp.Count == 1)
            {
                AppLogger.Info($"Auto-discover: 1 TOTP device for {profileDisplay}.");
                return new DiscoveryResult(DiscoveryOutcome.Picked, totp[0]);
            }
            AppLogger.Info($"Auto-discover: {totp.Count} TOTP devices for {profileDisplay}; prompting user to choose.");
            var picked = await UiPrompts.PromptForMfaDeviceChoiceAsync(profileDisplay, totp)
                .ConfigureAwait(false);
            return string.IsNullOrEmpty(picked)
                ? new DiscoveryResult(DiscoveryOutcome.Cancelled, null)
                : new DiscoveryResult(DiscoveryOutcome.Picked, picked);
        }
        catch (AwsCloudCalls.ListMfaDevicesException ex) when (ex.IsAccessDenied)
        {
            // The IAM policy doesn't allow ListMFADevices without MFA. Cleanly fall back
            // to the manual prompt; the cached serial will skip this on the next sign-in.
            AppLogger.Warning($"Auto-discover denied for {profileDisplay}: {ex.Message}");
            var hint =
                "Auto-discovery requires `iam:ListMFADevices`, which your IAM policy denies for long-term keys. " +
                $"Paste the TOTP MFA device ARN once for {profileDisplay} (must look like `arn:aws:iam::ACCT:mfa/USERNAME` — U2F / passkey ARNs aren't supported) " +
                "and we'll cache it in ~/.aws/credentials so you won't be asked again.";
            return await PromptForTotpSerialAsync(profileDisplay, hint).ConfigureAwait(false);
        }
        catch (Exception ex)
        {
            AppLogger.Warning($"Auto-discover failed for {profileDisplay}: {ex.Message}");
            var hint =
                $"Could not auto-discover the MFA device for {profileDisplay}. " +
                "Paste the TOTP MFA ARN from IAM (Console → Security credentials → MFA → Authenticator app); we'll cache it for next time.";
            return await PromptForTotpSerialAsync(profileDisplay, hint).ConfigureAwait(false);
        }
    }

    /// <summary>
    /// Manual ARN prompt with TOTP validation. Re-asks (with an explanation) if the
    /// user pastes a U2F / WebAuthn / SMS ARN, since <c>sts:GetSessionToken</c> can't
    /// use any of those.
    /// </summary>
    private static async Task<DiscoveryResult> PromptForTotpSerialAsync(string profileDisplay, string initialHint)
    {
        var hint = initialHint;
        while (true)
        {
            var entered = await UiPrompts.PromptForMfaArnAsync(profileDisplay, hint).ConfigureAwait(false);
            if (string.IsNullOrWhiteSpace(entered))
            {
                return new DiscoveryResult(DiscoveryOutcome.Cancelled, null);
            }
            var trimmed = entered.Trim();
            if (AwsCredentialLogic.IsTotpCompatibleMfaSerial(trimmed))
            {
                return new DiscoveryResult(DiscoveryOutcome.Picked, trimmed);
            }
            var kind = AwsCredentialLogic.NonTotpMfaKind(trimmed) ?? "non-TOTP";
            AppLogger.Warning($"Manual MFA prompt: rejected {kind} ARN for {profileDisplay}");
            hint =
                $"That looks like a {kind} ARN, which can't be used with token-code sign-in. " +
                "Paste a TOTP virtual or hardware MFA ARN instead — `arn:aws:iam::ACCT:mfa/USERNAME` (Authenticator app or hardware OTP token).";
        }
    }
}
