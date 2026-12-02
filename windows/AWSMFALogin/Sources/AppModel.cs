using System;
using System.Collections.Generic;
using System.IO;
using System.Threading.Tasks;
using AWSMFALogin.Views;
using Application = System.Windows.Application;
// `Timer` lives in both `System.Threading` and `System.Windows.Forms`; we use the Forms timer
// elsewhere. AppModel is intentionally non-UI; the periodic refresh is driven by the tray.

namespace AWSMFALogin.Sources;

/// <summary>
/// Façade between the tray menu and AWS work. Background work is async; UI updates are
/// marshalled through the WPF dispatcher via the change callback.
/// </summary>
internal sealed class AppModel
{
    private readonly AuthenticationOrchestrator _orchestrator = new();
    private AppPreferences _preferences;
    private List<ProfileRow> _profiles = new();
    private string? _banner;
    private bool _credentialsFileMissing;
    private bool _isWorking;
    /// <summary>Per-profile in-flight metadata fetch (avoids concurrent duplicate API calls).</summary>
    private readonly HashSet<string> _metadataFetchInFlight = new(StringComparer.Ordinal);
    /// <summary>
    /// Minimum interval between user-driven metadata refreshes (icon click / menu open /
    /// sign-in). The 60s tray timer NEVER triggers metadata refreshes — only the local
    /// file is re-read for session-validity / banner / notification logic.
    /// </summary>
    private static readonly TimeSpan MetadataFreshness = TimeSpan.FromSeconds(60);
    /// <summary>In-memory dedup so a single expired session doesn't re-prompt every minute if the user cancels.</summary>
    private readonly HashSet<string> _autoSignInDelivered = new(StringComparer.Ordinal);
    /// <summary>
    /// Set when the user closes the guided credential-onboarding window without saving.
    /// Suppresses auto-reopen for the rest of this session so the recurring 60s refresh /
    /// menu-open refresh doesn't pop the window back up repeatedly. Cleared after a save.
    /// </summary>
    private bool _onboardingDismissed;

    public event Action? StateChanged;
    /// <summary>Raised once per refresh tick after profile state, metadata, and notification triggers are settled.</summary>
    public event Action? PollTickEvaluated;
    /// <summary>
    /// Raised by flows that want to surface a one-off informational message via the OS toast
    /// system (instead of writing to the menu's banner row). The tray manager forwards it to
    /// <see cref="UserNotificationsService.NotifyInfo"/>.
    /// </summary>
    public event Action<string, string>? InfoNotificationRequested;

    public AppModel()
    {
        _preferences = AppPreferenceStorage.Load();
        _orchestrator.InfoNotifier = RaiseInfoNotification;
        EnableOpenAtLoginIfFirstRun();
        RepairStartupRegistrationIfStale();
        // App launch counts as a user-driven event — refresh metadata too so the first
        // menu open already shows up-to-date identity / key-age info.
        RefreshProfiles(clearBanner: false, refreshMetadata: true);
    }

    /// <summary>
    /// On the very first launch on this user account, register the app under the
    /// per-user <c>Run</c> key so the menu bar / tray icon comes back automatically
    /// after each reboot. The <c>FirstRunCompleted</c> flag is flipped regardless of
    /// success so a registry failure isn't retried on every subsequent launch — the
    /// user can always toggle "Open at Login" manually from Settings.
    /// </summary>
    private void EnableOpenAtLoginIfFirstRun()
    {
        if (_preferences.FirstRunCompleted) return;
        _preferences.FirstRunCompleted = true;
        AppPreferenceStorage.Save(_preferences);

        // Skip if already registered (e.g. previous install or external tooling) — we
        // don't want to overwrite a path the user set up by themselves.
        if (StartupRegistration.IsEnabled())
        {
            AppLogger.Info("First run: Open at Login already registered, leaving as is");
            return;
        }
        try
        {
            StartupRegistration.SetEnabled(true, CurrentExecutablePath());
            AppLogger.Info("First run: enabled Open at Login by default");
            Notify();
        }
        catch (Exception ex)
        {
            // HKCU\…\Run failures are rare (no admin needed) but if it happens we just
            // log; the user can retry from Settings.
            AppLogger.Warning($"First run: could not auto-enable Open at Login: {ex.Message}");
        }
    }

    /// <summary>
    /// When Open at Login is enabled but the stored <c>Run</c> command points somewhere
    /// other than the current executable (e.g. the portable .exe was moved or recopied to
    /// a different folder), Windows silently fails to launch it on the next reboot and the
    /// tray icon never reappears. Re-point the entry to wherever we are running from now so
    /// the app reliably comes back after a restart.
    /// </summary>
    private void RepairStartupRegistrationIfStale()
    {
        try
        {
            if (!StartupRegistration.IsEnabled()) return;
            var exe = CurrentExecutablePath();
            var expected = $"\"{exe}\"";
            var current = StartupRegistration.CurrentCommand();
            if (!string.Equals(current, expected, StringComparison.OrdinalIgnoreCase))
            {
                StartupRegistration.SetEnabled(true, exe);
                AppLogger.Info($"Repaired Open at Login path to current executable: {exe}");
                Notify();
            }
        }
        catch (Exception ex)
        {
            AppLogger.Warning($"Could not repair Open at Login path: {ex.Message}");
        }
    }

    /// <summary>
    /// Resolve the path to this running executable. Always prefer <see cref="Environment.ProcessPath"/>:
    /// <c>Assembly.Location</c> is empty in single-file publishes.
    /// </summary>
    private static string CurrentExecutablePath()
    {
        var exe = Environment.ProcessPath;
        if (string.IsNullOrEmpty(exe))
        {
            exe = Path.Combine(AppContext.BaseDirectory, "AWSMFALogin.exe");
        }
        return exe;
    }

    private void RaiseInfoNotification(string title, string body)
    {
        var app = Application.Current;
        if (app?.Dispatcher is { } dispatcher && !dispatcher.CheckAccess())
        {
            dispatcher.BeginInvoke(new Action(() => InfoNotificationRequested?.Invoke(title, body)));
            return;
        }
        InfoNotificationRequested?.Invoke(title, body);
    }

    public IReadOnlyList<ProfileRow> Profiles => _profiles;
    public string? Banner => _banner;
    public bool CredentialsFileMissing => _credentialsFileMissing;
    public bool IsWorking => _isWorking;
    public AppPreferences Preferences => _preferences;

    public ProfileMetadata? MetadataFor(string longTerm)
    {
        return _preferences.ProfileMetadata.TryGetValue(longTerm, out var v) ? v : null;
    }

    public bool IsNotificationDelivered(string key) => _preferences.NotificationsDelivered.Contains(key);

    public void MarkNotificationDelivered(string key)
    {
        if (_preferences.NotificationsDelivered.Contains(key)) return;
        _preferences.NotificationsDelivered.Add(key);
        // Bound the list so it doesn't grow unbounded across years of usage.
        if (_preferences.NotificationsDelivered.Count > 200)
        {
            _preferences.NotificationsDelivered.RemoveRange(0, 100);
        }
        AppPreferenceStorage.Save(_preferences);
    }

    public bool IsRotationNoticeFresh(string profile)
    {
        if (!_preferences.NotificationsRotationStamps.TryGetValue(profile, out var last)) return false;
        return DateTime.UtcNow - last < TimeSpan.FromHours(24);
    }

    public void RecordRotationNotice(string profile)
    {
        _preferences.NotificationsRotationStamps[profile] = DateTime.UtcNow;
        AppPreferenceStorage.Save(_preferences);
    }

    public AuthKeyMaintenancePreferences MaintenancePrefs => new(
        _preferences.AwsKeyExpirationDays,
        _preferences.AwsKeyWarningDays,
        _preferences.ExtraIamKeyPolicy);

    public bool OpenAtLogin => StartupRegistration.IsEnabled();

    /// <summary>
    /// Re-read <c>~/.aws/credentials</c>, recompute session validity, fire notification
    /// triggers. Pass <paramref name="refreshMetadata"/>=true to also kick off
    /// <c>STS:GetCallerIdentity</c> + <c>IAM:ListAccessKeys</c> for each profile (subject
    /// to the <see cref="MetadataFreshness"/> throttle). The recurring 60s tray timer
    /// always uses <c>false</c>; AWS calls only happen on user-driven events
    /// (icon click / menu open, after sign-in).
    /// </summary>
    public void RefreshProfiles(bool clearBanner, bool refreshMetadata = false)
    {
        if (clearBanner) _banner = null;

        if (!File.Exists(MfaConstants.AwsCredentialsPath))
        {
            _profiles = new List<ProfileRow>();
            _credentialsFileMissing = true;
            _banner = null;
            Notify();
            ShowOnboardingIfNeeded();
            return;
        }
        _credentialsFileMissing = false;
        AwsIniFile? loadedIni = null;
        try
        {
            var ini = AwsIniFile.Load(MfaConstants.AwsCredentialsPath);
            loadedIni = ini;
            var names = AwsCredentialLogic.LongTermProfiles(ini);
            var rows = new List<ProfileRow>(names.Count);
            foreach (var lt in names)
            {
                var (ok, exp) = AwsCredentialLogic.SessionValidity(lt, ini);
                rows.Add(new ProfileRow(lt, ok, exp));
            }
            _profiles = rows;
        }
        catch (Exception ex)
        {
            _banner = ex.Message;
        }
        Notify();

        if (refreshMetadata && loadedIni is not null)
        {
            foreach (var row in _profiles)
            {
                _ = RefreshMetadataIfStaleAsync(row.LongTermName, loadedIni, force: false);
            }
        }
        // Notify subscribers (TrayManager) so they can fire any notifications/auto-signin.
        PollTickEvaluated?.Invoke();

        // No usable long-term profiles → guide the user through pasting credentials,
        // mirroring the macOS onboarding panel.
        ShowOnboardingIfNeeded();
    }

    /// <summary>
    /// Show the guided credential-onboarding window when there are no usable long-term
    /// profiles (file missing, empty, or only ineligible sections). Mirrors the macOS
    /// <c>showOnboardingIfNeeded</c>. The window is single-instance, and once the user
    /// dismisses it without saving we stop auto-reopening for this session so the
    /// recurring refresh doesn't fight the user.
    /// </summary>
    private void ShowOnboardingIfNeeded()
    {
        if (_profiles.Count > 0) return;
        if (_onboardingDismissed) return;
        if (CredentialOnboardingController.IsOpen) return;

        var dispatcher = Application.Current?.Dispatcher;
        if (dispatcher is null) return;

        dispatcher.BeginInvoke(new Action(() =>
        {
            if (_profiles.Count > 0 || _onboardingDismissed) return;
            CredentialOnboardingController.Show(
                onSaved: () =>
                {
                    _onboardingDismissed = false;
                    RefreshProfiles(clearBanner: true, refreshMetadata: true);
                },
                onOpenFileInstead: EditCredentialsFile,
                onDismissedWithoutSaving: () => _onboardingDismissed = true);
        }));
    }

    /// <summary>Forces an immediate metadata refresh for a single profile (e.g. right after auth).</summary>
    public Task ForceMetadataRefreshAsync(string longTerm)
    {
        AwsIniFile? ini = null;
        try
        {
            if (File.Exists(MfaConstants.AwsCredentialsPath))
            {
                ini = AwsIniFile.Load(MfaConstants.AwsCredentialsPath);
            }
        }
        catch (Exception ex)
        {
            AppLogger.Debug($"ForceMetadataRefresh load failed: {ex.Message}");
        }
        if (ini is null) return Task.CompletedTask;
        return RefreshMetadataIfStaleAsync(longTerm, ini, force: true);
    }

    private Task RefreshMetadataIfStaleAsync(string longTerm, AwsIniFile credentials, bool force)
    {
        if (!force && _preferences.ProfileMetadata.TryGetValue(longTerm, out var cached) &&
            cached.LastFetchedUtc is DateTime lastFetched &&
            (DateTime.UtcNow - lastFetched) < MetadataFreshness)
        {
            return Task.CompletedTask;
        }
        lock (_metadataFetchInFlight)
        {
            if (!_metadataFetchInFlight.Add(longTerm)) return Task.CompletedTask;
        }

        AwsIniFile configIni;
        try
        {
            configIni = AwsIniFile.Load(MfaConstants.AwsConfigPath);
        }
        catch
        {
            configIni = new AwsIniFile();
        }
        var region = AwsCredentialLogic.ResolveRegion(longTerm, configIni);
        var akid = AwsCredentialLogic.AccessKeyId(longTerm, credentials);
        var secret = AwsCredentialLogic.SecretAccessKey(longTerm, credentials);
        if (string.IsNullOrEmpty(akid) || string.IsNullOrEmpty(secret))
        {
            lock (_metadataFetchInFlight) { _metadataFetchInFlight.Remove(longTerm); }
            return Task.CompletedTask;
        }

        var display = ProfileNaming.DisplayName(longTerm);
        var sessionKeys = credentials.MergedKeys(display);
        sessionKeys.TryGetValue("aws_session_token", out var sessionTokenRaw);
        var sessionToken = sessionTokenRaw?.Trim();
        sessionKeys.TryGetValue("aws_access_key_id", out var sessionAkid);
        sessionKeys.TryGetValue("aws_secret_access_key", out var sessionSecret);
        var useSession = !string.IsNullOrEmpty(sessionToken) && !string.IsNullOrEmpty(sessionAkid) && !string.IsNullOrEmpty(sessionSecret);

        var callAkid = useSession ? sessionAkid! : akid;
        var callSecret = useSession ? sessionSecret! : secret;
        var callToken = useSession ? sessionToken : null;

        return Task.Run(async () =>
        {
            try
            {
                var fetched = await AwsCloudCalls.FetchProfileMetadataAsync(
                    region, callAkid, callSecret, callToken, akid).ConfigureAwait(false);

                _preferences.ProfileMetadata.TryGetValue(longTerm, out var existing);
                existing ??= new ProfileMetadata();
                if (!string.IsNullOrEmpty(fetched.AccountId)) existing.AccountId = fetched.AccountId;
                if (!string.IsNullOrEmpty(fetched.UserName)) existing.UserName = fetched.UserName;
                if (!string.IsNullOrEmpty(fetched.AccessKeyId)) existing.AccessKeyId = fetched.AccessKeyId;
                if (fetched.KeyCreatedAtUtc is not null) existing.KeyCreatedAtUtc = fetched.KeyCreatedAtUtc;
                existing.LastFetchedUtc = fetched.LastFetchedUtc;
                _preferences.ProfileMetadata[longTerm] = existing;
                AppPreferenceStorage.Save(_preferences);
                Notify();
            }
            catch (Exception ex)
            {
                AppLogger.Debug($"metadata refresh failed for {longTerm}: {ex.Message}");
            }
            finally
            {
                lock (_metadataFetchInFlight) { _metadataFetchInFlight.Remove(longTerm); }
            }
        });
    }

    /// <summary>Returns true if the auto-sign-in flow already triggered for this `(profile, expiration)` pair.</summary>
    public bool TryReserveAutoSignInTrigger(string longTerm, DateTime expirationUtc)
    {
        var epoch = (long)(expirationUtc.ToUniversalTime() - new DateTime(1970, 1, 1, 0, 0, 0, DateTimeKind.Utc)).TotalSeconds;
        var key = $"{longTerm}#{epoch}";
        lock (_autoSignInDelivered)
        {
            return _autoSignInDelivered.Add(key);
        }
    }

    public void SignIn(string longTerm, bool force) => RunFlow(allProfiles: false, force: force, single: longTerm);
    public void SignInAll() => RunFlow(allProfiles: true, force: false, single: null);

    public async void CloseSession(string longTerm)
    {
        if (_isWorking) return;
        _isWorking = true;
        Notify();
        var display = ProfileNaming.DisplayName(longTerm);
        try
        {
            var confirmed = await UiPrompts.ConfirmDangerAsync(
                "Close MFA session?",
                $"Remove the temporary credentials for {display} from " +
                $"{MfaConstants.AwsCredentialsPath}? The long-term profile will be preserved.",
                "Close Session").ConfigureAwait(true);
            if (!confirmed) return;

            var credentials = AwsIniFile.Load(MfaConstants.AwsCredentialsPath);
            if (credentials.RemoveSection(display))
            {
                credentials.SaveAtomic(MfaConstants.AwsCredentialsPath);
            }
            _banner = $"Session closed for {display}.";
            RaiseInfoNotification(
                $"Session closed for {display}",
                "Temporary MFA credentials were removed.");
        }
        catch (Exception ex)
        {
            _banner = $"Could not close session: {ex.Message}";
            AppLogger.Error($"CloseSession: {ex.Message}");
        }
        finally
        {
            _isWorking = false;
            RefreshProfiles(clearBanner: false);
        }
    }

    private void RunFlow(bool allProfiles, bool force, string? single)
    {
        if (_isWorking) return;
        _isWorking = true;
        _banner = null;
        Notify();

        Task.Run(async () =>
        {
            try
            {
                if (!File.Exists(MfaConstants.AwsCredentialsPath))
                {
                    _banner = "~/.aws/credentials was not found.";
                    return;
                }

                if (!allProfiles && single is not null)
                {
                    var result = await _orchestrator.AuthenticateProfileAsync(
                        longTermProfile: single,
                        force: force,
                        durationSeconds: _preferences.SessionDurationSeconds,
                        allowSkip: false,
                        keyMaintenance: MaintenancePrefs).ConfigureAwait(false);
                    ApplyResultBanner(result, single);
                    _ = ForceMetadataRefreshAsync(single);
                    return;
                }

                var ini = AwsIniFile.Load(MfaConstants.AwsCredentialsPath);
                var longTerms = AwsCredentialLogic.LongTermProfiles(ini);
                if (longTerms.Count == 0)
                {
                    _banner = $"No profiles ending with \"{MfaConstants.LongTermSuffix}\".";
                    return;
                }
                for (var i = 0; i < longTerms.Count; i++)
                {
                    var lt = longTerms[i];
                    var result = await _orchestrator.AuthenticateProfileAsync(
                        longTermProfile: lt,
                        force: false,
                        durationSeconds: _preferences.SessionDurationSeconds,
                        allowSkip: true,
                        keyMaintenance: MaintenancePrefs).ConfigureAwait(false);

                    if (result is AuthFlowResult.SkippedUser) continue;
                    if (result is AuthFlowResult.Failed failed)
                    {
                        _banner = failed.Message;
                        return;
                    }
                    if (result is AuthFlowResult.Authenticated ok)
                    {
                        // Per-profile balloon so the user gets immediate
                        // feedback even when the menu is closed.
                        var display = ProfileNaming.DisplayName(lt);
                        RaiseInfoNotification($"Signed in to {display}", ok.Summary);
                        // Tiny pause so the previous balloon is visibly
                        // distinct from the next profile's MFA window —
                        // Windows replaces an in-flight balloon when a new
                        // one is requested too quickly.
                        if (i < longTerms.Count - 1)
                        {
                            await Task.Delay(700).ConfigureAwait(false);
                        }
                    }
                    _ = ForceMetadataRefreshAsync(lt);
                }
                _banner = "Finished signing in to all profiles.";
            }
            catch (Exception ex)
            {
                _banner = ex.Message;
                AppLogger.Error($"RunFlow: {ex.Message}");
            }
            finally
            {
                _isWorking = false;
                RefreshProfiles(clearBanner: false);
            }
        });
    }

    private void ApplyResultBanner(AuthFlowResult result, string? longTerm = null)
    {
        _banner = result switch
        {
            AuthFlowResult.Authenticated a => a.Summary,
            AuthFlowResult.SkippedValid => "Already signed in with a valid session.",
            AuthFlowResult.SkippedUser => "Skipped.",
            AuthFlowResult.Failed f => f.Message,
            _ => null,
        };

        // The MFA dialog closes silently on success and the menu bar's first row
        // is only visible while the menu is open. Surface confirmation through
        // the OS notification system (NotifyIcon balloon) so it appears
        // immediately. Requires Settings → Notifications → AWS MFA Login to be
        // enabled and Focus Assist to be off; the test-notification button in
        // Settings helps users verify their configuration.
        if (result is AuthFlowResult.Authenticated authenticated && longTerm is not null)
        {
            var display = ProfileNaming.DisplayName(longTerm);
            RaiseInfoNotification($"Signed in to {display}", authenticated.Summary);
        }
    }

    public void RevealAwsFolder()
    {
        var dir = Path.GetDirectoryName(MfaConstants.AwsCredentialsPath) ?? string.Empty;
        try
        {
            if (!Directory.Exists(dir))
            {
                Directory.CreateDirectory(dir);
            }
            System.Diagnostics.Process.Start("explorer.exe", $"\"{dir}\"");
        }
        catch (Exception ex)
        {
            AppLogger.Warning($"Reveal ~/.aws failed: {ex.Message}");
        }
    }

    /// <summary>
    /// Open <c>~/.aws/credentials</c> in the user's default text editor. If the file
    /// (or the <c>~/.aws</c> directory) does not exist, create them first and seed
    /// the credentials file with <see cref="MfaConstants.CredentialsTemplate"/> so
    /// the user has something concrete to edit. The boilerplate uses placeholder
    /// strings (<c>AKIA_KEY_HERE</c>, etc.) which
    /// <see cref="AwsCredentialLogic.HasPlaceholderValues"/> later refuses to sign in
    /// with.
    /// </summary>
    public void EditCredentialsFile()
    {
        var path = MfaConstants.AwsCredentialsPath;
        var dir = Path.GetDirectoryName(path) ?? string.Empty;
        try
        {
            if (!string.IsNullOrEmpty(dir) && !Directory.Exists(dir))
            {
                Directory.CreateDirectory(dir);
            }
            if (!File.Exists(path))
            {
                // Atomic-ish: write to temp + move. Avoids a half-written file if the
                // process is killed mid-write.
                var tmp = path + ".tmp";
                File.WriteAllText(tmp, MfaConstants.CredentialsTemplate);
                File.Move(tmp, path, overwrite: false);
                AppLogger.Info("Created ~/.aws/credentials from template");
                RefreshProfiles(clearBanner: false);
            }
        }
        catch (Exception ex)
        {
            _banner = $"Could not prepare ~/.aws/credentials: {ex.Message}";
            AppLogger.Warning($"EditCredentialsFile prep failed: {ex.Message}");
            Notify();
            return;
        }

        try
        {
            // The credentials file has no extension, so opening the path directly with
            // UseShellExecute makes Windows pop the "How do you want to open this file?"
            // picker every time. Launch Notepad explicitly instead: it is always present,
            // never prompts, and gives the user a consistent editor.
            var psi = new System.Diagnostics.ProcessStartInfo
            {
                FileName = "notepad.exe",
                Arguments = $"\"{path}\"",
                UseShellExecute = false,
            };
            System.Diagnostics.Process.Start(psi);
        }
        catch (Exception ex)
        {
            AppLogger.Warning($"Open credentials file failed: {ex.Message}");
            // Fallback: at least show the file in Explorer so the user can open it manually.
            try
            {
                System.Diagnostics.Process.Start("explorer.exe", $"/select,\"{path}\"");
            }
            catch
            {
                _banner = $"Could not open credentials file: {ex.Message}";
                Notify();
            }
        }
    }

    public void RevealLogsFolder()
    {
        try
        {
            System.Diagnostics.Process.Start("explorer.exe", $"\"{MfaConstants.LogDirectory()}\"");
        }
        catch (Exception ex)
        {
            AppLogger.Warning($"Open logs folder failed: {ex.Message}");
        }
    }

    public void ShowConfigurationHelp()
    {
        Application.Current?.Dispatcher.BeginInvoke(new Action(() =>
        {
            var window = new ConfigurationHelpWindow();
            window.Show();
            window.Activate();
        }));
    }

    /// <summary>
    /// Open the structured Profile Editor (add / edit / delete a profile). Single-instance;
    /// changes made in the editor refresh the tray immediately via the change callback.
    /// </summary>
    public void ShowProfileEditor()
    {
        Application.Current?.Dispatcher.BeginInvoke(new Action(() =>
        {
            ProfileEditorController.Show(onProfilesChanged: () =>
                RefreshProfiles(clearBanner: true, refreshMetadata: true));
        }));
    }

    /// <summary>
    /// Open the standard IAM-user sign-in page for this profile's AWS account in the
    /// default browser. The URL pre-fills the account ID; the user authenticates with
    /// their IAM username + password + MFA in the browser, exactly as if they typed
    /// <c>https://&lt;accountId&gt;.signin.aws.amazon.com/console</c> themselves.
    /// The app does NOT touch credentials here: no STS calls, no federation tokens,
    /// no AssumeRole. This is just a deep link to the standard AWS sign-in page,
    /// keeping the security model identical to the user logging in by hand.
    /// </summary>
    public void OpenConsole(string longTerm)
    {
        var display = ProfileNaming.DisplayName(longTerm);
        var accountId = ResolveAccountId(longTerm);
        if (string.IsNullOrEmpty(accountId))
        {
            InfoNotificationRequested?.Invoke(
                "Cannot open AWS Console",
                $"Account ID unknown for {display}. Sign in once first, or set mfa_serial in ~/.aws/config.");
            return;
        }
        var url = $"https://{accountId}.signin.aws.amazon.com/console";
        try
        {
            System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo
            {
                FileName = url,
                UseShellExecute = true,
            });
            InfoNotificationRequested?.Invoke(
                "AWS Console",
                $"Opened sign-in for {display} (account {accountId}).");
            AppLogger.Info($"Opened AWS Console sign-in for {display} (account {accountId})");
        }
        catch (Exception ex)
        {
            InfoNotificationRequested?.Invoke(
                "Could not open AWS Console",
                ex.Message);
            AppLogger.Warning($"Open AWS Console failed for {display}: {ex.Message}");
        }
    }

    /// <summary>
    /// Two sources, in order:
    /// 1. The cached <see cref="ProfileMetadata.AccountId"/> populated by sts:GetCallerIdentity
    ///    after the first sign-in (most accurate).
    /// 2. The 12-digit account segment of the mfa_serial ARN
    ///    (<c>arn:aws:iam::714967089364:mfa/&lt;user&gt;</c>) — works even if the profile has
    ///    never signed in, as long as mfa_serial is configured.
    /// </summary>
    private string? ResolveAccountId(string longTerm)
    {
        var meta = MetadataFor(longTerm);
        if (!string.IsNullOrEmpty(meta?.AccountId))
        {
            return meta!.AccountId;
        }
        AwsIniFile cred;
        AwsIniFile conf;
        try { cred = AwsIniFile.Load(MfaConstants.AwsCredentialsPath); } catch { cred = new AwsIniFile(); }
        try { conf = AwsIniFile.Load(MfaConstants.AwsConfigPath); } catch { conf = new AwsIniFile(); }
        var serial = AwsCredentialLogic.MfaSerial(longTerm, conf, cred);
        return string.IsNullOrEmpty(serial) ? null : AwsCredentialLogic.AccountIdFromMfaSerial(serial!);
    }

    public void SetSessionDuration(int seconds)
    {
        _preferences.SessionDurationSeconds = AppPreferenceStorage.ClampSessionDuration(seconds);
        AppPreferenceStorage.Save(_preferences);
        Notify();
    }

    public void SetKeyExpirationDays(int days)
    {
        _preferences.AwsKeyExpirationDays = AppPreferenceStorage.ClampKeyExpirationDays(days);
        AppPreferenceStorage.Save(_preferences);
        Notify();
    }

    public void SetKeyWarningDays(int days)
    {
        _preferences.AwsKeyWarningDays = Math.Max(1, days);
        AppPreferenceStorage.Save(_preferences);
        Notify();
    }

    public void SetExtraIamKeyPolicy(ExtraIamKeyPolicy policy)
    {
        _preferences.ExtraIamKeyPolicy = policy;
        AppPreferenceStorage.Save(_preferences);
        Notify();
    }

    public void SetNotificationsEnabled(bool enabled)
    {
        _preferences.NotificationsEnabled = enabled;
        AppPreferenceStorage.Save(_preferences);
        Notify();
    }

    public void SetNotificationsLeadMinutes(int minutes)
    {
        _preferences.NotificationsLeadMinutes = AppPreferenceStorage.ClampNotificationsLeadMinutes(minutes);
        AppPreferenceStorage.Save(_preferences);
        Notify();
    }

    public void SetAutoSignInOnExpire(bool enabled)
    {
        _preferences.AutoSignInOnExpire = enabled;
        AppPreferenceStorage.Save(_preferences);
        Notify();
    }

    public void SetOpenAtLogin(bool enabled)
    {
        try
        {
            StartupRegistration.SetEnabled(enabled, CurrentExecutablePath());
            Notify();
        }
        catch (Exception ex)
        {
            _banner = $"Could not change Open at Login: {ex.Message}";
            Notify();
        }
    }

    private void Notify()
    {
        var handler = StateChanged;
        if (handler is null) return;
        var dispatcher = Application.Current?.Dispatcher;
        if (dispatcher is null || dispatcher.CheckAccess())
        {
            handler();
        }
        else
        {
            dispatcher.BeginInvoke(handler);
        }
    }
}
