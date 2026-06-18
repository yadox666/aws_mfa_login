import AppKit
import Foundation
import SotoIAM

enum AuthFlowResult {
    case authenticated(summary: String)
    case skippedValid
    case skippedUser
    case failed(String)
}

/// Mirrors Python orchestration: MFA session, caller identity, key age / rotation / extra keys.
@MainActor
final class AuthenticationOrchestrator {
    private let mfaPanel = MFAPanelController()

    /// Re-foreground the active MFA / ARN / picker panel if one is currently
    /// presented. Called from the app delegate when the user clicks the menu
    /// bar icon and the dialog has been buried under other windows.
    func bringMFAPanelToFront() {
        mfaPanel.bringToFront()
    }

    func authenticateProfile(
        longTermProfile: String,
        force: Bool,
        durationSeconds: Int,
        allowSkip: Bool,
        keyMaintenance: AuthKeyMaintenancePreferences
    ) async -> AuthFlowResult {
        guard FileManager.default.fileExists(atPath: MFAConstants.awsCredentialsURL.path) else {
            return .failed(AWSError.missingCredentialsFile.localizedDescription)
        }

        do {
            var credentialsINI = try AWSINIFile.load(url: MFAConstants.awsCredentialsURL)
            let configINI = try AWSINIFile.load(url: MFAConstants.awsConfigURL)

            let displayName = ProfileNaming.displayName(longTermProfile: longTermProfile)

            // Refuse to call STS with the boilerplate placeholders we wrote when the user
            // chose "Settings → Edit credentials file" on a fresh install. Otherwise we'd
            // ship literal "AKIA_KEY_HERE" to AWS and leak a confusing access-denied
            // error path.
            if AWSCredentialLogic.hasPlaceholderValues(
                longTermProfile: longTermProfile,
                credentials: credentialsINI,
                config: configINI
            ) {
                AppLogger.warning("Refusing sign-in for \(displayName): placeholder credentials still present.")
                return .failed("Profile \(displayName) still has placeholder credentials. Choose Settings → Edit credentials file and replace AKIA_KEY_HERE / YOUR_SECRET_HERE / MFA_ARN_HERE with real values.")
            }

            let (valid, expiration) = AWSCredentialLogic.sessionValidity(
                longTermProfile: longTermProfile,
                credentials: credentialsINI
            )
            if valid && !force {
                let remaining = expiration.map { Self.remainingPhrase(until: $0) } ?? ""
                AppLogger.info("Session still valid for \(displayName) \(remaining)")
                return .skippedValid
            }

            var mfaSerial = AWSCredentialLogic.mfaSerial(
                longTermProfile: longTermProfile,
                config: configINI,
                credentials: credentialsINI
            )

            guard let akidBase = AWSCredentialLogic.accessKeyId(longTermProfile: longTermProfile, credentials: credentialsINI),
                  let secretBase = AWSCredentialLogic.secretAccessKey(longTermProfile: longTermProfile, credentials: credentialsINI) else {
                return .failed("Long-term keys are incomplete for \(displayName).")
            }

            let region = AWSCredentialLogic.resolveRegion(longTermProfile: longTermProfile, config: configINI)

            // Auto-discover the MFA device serial when it's not yet in
            // ~/.aws/{credentials,config}. The AWS-recommended IAM template grants
            // `iam:ListMFADevices` without MFA so users can bootstrap themselves; in
            // restrictive environments we fall back to a manual paste-the-ARN prompt.
            if mfaSerial == nil {
                let discovered = await Self.autoDiscoverMFASerial(
                    accessKeyId: akidBase,
                    secretAccessKey: secretBase,
                    profileDisplay: displayName,
                    panel: mfaPanel
                )
                switch discovered {
                case let .picked(serial):
                    do {
                        try AWSCredentialLogic.persistMFASerial(
                            longTermProfile: longTermProfile,
                            serial: serial,
                            credentials: &credentialsINI
                        )
                        AppLogger.info("Auto-discovered MFA serial for \(displayName) and cached in ~/.aws/credentials")
                    } catch {
                        // Caching is best-effort: the sign-in still works for this run, the
                        // user will just be re-asked next time. Don't block on a write error.
                        AppLogger.warning("Could not persist mfa_serial for \(displayName): \(error.localizedDescription)")
                    }
                    mfaSerial = serial
                case .cancelled:
                    return .failed("Sign-in cancelled.")
                case .noDevices:
                    return .failed("No MFA devices are registered for this IAM user. Enable MFA in the AWS console (Security credentials → MFA) and try again.")
                case let .noTOTPDevices(kinds):
                    let kindLabel = kinds.joined(separator: ", ")
                    return .failed("Only \(kindLabel) is registered for \(displayName). This app needs a TOTP virtual / hardware MFA. Add one in the AWS console (Security credentials → MFA → Authenticator app) and try again.")
                }
            }

            // Validate any pre-existing serial that came from the INI file. A user who
            // hand-edited ~/.aws/{credentials,config} may have pasted a U2F / WebAuthn
            // ARN there; the STS call would only fail later with a generic InvalidToken
            // error. Reject up front with a clear message.
            if let existing = mfaSerial, !AWSCredentialLogic.isTOTPCompatibleMFASerial(existing) {
                let kind = AWSCredentialLogic.nonTOTPMFAKind(existing) ?? "non-TOTP"
                return .failed("\(displayName) has a \(kind) configured (`\(existing)`). Only TOTP virtual / hardware MFA is supported. Replace `aws_mfa_device` in ~/.aws/credentials with a `mfa/` ARN, or remove it and we'll auto-discover one.")
            }

            guard let mfaSerial else {
                return .failed("MFA device ARN is required.")
            }

            var stsCredentials: MFATemporaryCredentials?
            // Account ID is parsed from the MFA serial (`arn:aws:iam::ACCT:mfa/...`).
            // Authenticator apps often label TOTP entries with only the account number,
            // so surfacing it in the prompt helps users find the right entry quickly.
            let accountId = AWSCredentialLogic.accountId(fromMFASerial: mfaSerial)

            attemptLoop: for attempt in 1 ... MFAConstants.mfaMaxAttempts {
                let outcome = await mfaPanel.promptForMFACode(
                    profileDisplay: displayName,
                    accountId: accountId,
                    attempt: attempt,
                    maxAttempts: MFAConstants.mfaMaxAttempts,
                    allowSkip: allowSkip && attempt == 1,
                    durationSeconds: durationSeconds
                )

                switch outcome {
                case .skipped:
                    AppLogger.warning("Skipped MFA for \(displayName)")
                    return .skippedUser
                case .cancelled:
                    return .failed("Cancelled.")
                case let .submitted(code):
                    let trimmed = code.trimmingCharacters(in: .whitespacesAndNewlines)
                    guard trimmed.allSatisfy(\.isNumber), trimmed.count == MFAConstants.mfaTokenLength else {
                        await alertInformative(
                            title: "Invalid code",
                            message: "Enter the \(MFAConstants.mfaTokenLength)-digit code from your authenticator app."
                        )
                        continue attemptLoop
                    }

                    do {
                        stsCredentials = try await AWSCloudCalls.getSessionToken(
                            region: region,
                            accessKeyId: akidBase,
                            secretAccessKey: secretBase,
                            durationSeconds: durationSeconds,
                            serialNumber: mfaSerial,
                            tokenCode: trimmed
                        )
                        break attemptLoop
                    } catch {
                        AppLogger.debug("STS attempt \(attempt) failed: \(String(describing: error))")
                        if AWSCloudCalls.isLikelyMFATokenFailure(error), attempt < MFAConstants.mfaMaxAttempts {
                            await alertInformative(
                                title: "Code not accepted",
                                message: "Check your MFA code and try again (\(attempt) of \(MFAConstants.mfaMaxAttempts))."
                            )
                            continue
                        }
                        if attempt >= MFAConstants.mfaMaxAttempts {
                            return .failed(AWSError.authenticationFailed.localizedDescription)
                        }
                        return .failed(error.localizedDescription)
                    }
                }
            }

            guard let fresh = stsCredentials else {
                return .failed(AWSError.invalidCredentialResponse.localizedDescription)
            }

            try AWSCredentialLogic.mergeMFASession(into: &credentialsINI, longTermProfile: longTermProfile, stsCredentials: fresh)

            AppLogger.info("Authenticated \(displayName)")

            var summaryParts: [String] = []
            do {
                let line = try await AWSCloudCalls.callerSummary(
                    region: region,
                    accessKeyId: fresh.accessKeyId,
                    secretAccessKey: fresh.secretAccessKey,
                    sessionToken: fresh.sessionToken
                )
                summaryParts.append(line)
                AppLogger.info("Caller identity: \(line)")
            } catch {
                AppLogger.warning("Could not fetch session info: \(error.localizedDescription)")
            }

            credentialsINI = try AWSINIFile.load(url: MFAConstants.awsCredentialsURL)
            await runKeyMaintenance(
                sessionAccessKeyId: fresh.accessKeyId,
                sessionSecret: fresh.secretAccessKey,
                sessionToken: fresh.sessionToken,
                longTermProfile: longTermProfile,
                prefs: keyMaintenance
            )

            let summary = summaryParts.joined(separator: "\n")
            return .authenticated(summary: summary.isEmpty ? "Signed in as \(displayName)." : summary)
        } catch {
            AppLogger.error("authenticateProfile error: \(error.localizedDescription)")
            return .failed(error.localizedDescription)
        }
    }

    private static func remainingPhrase(until expiration: Date) -> String {
        let secs = Int(max(0, expiration.timeIntervalSinceNow))
        let hours = secs / 3600
        let minutes = (secs % 3600) / 60
        return "\(hours)h \(minutes)m remaining"
    }

    private func runKeyMaintenance(
        sessionAccessKeyId: String,
        sessionSecret: String,
        sessionToken: String,
        longTermProfile: String,
        prefs: AuthKeyMaintenancePreferences
    ) async {
        guard let credentialsINI = try? AWSINIFile.load(url: MFAConstants.awsCredentialsURL) else {
            AppLogger.warning("Could not reload ~/.aws/credentials for key checks.")
            return
        }
        let displayName = ProfileNaming.displayName(longTermProfile: longTermProfile)

        await AWSCloudCalls.withIAMClient(
            accessKeyId: sessionAccessKeyId,
            secretAccessKey: sessionSecret,
            sessionToken: sessionToken
        ) { iam in
            let keysINI = AWSCredentialLogic.accessKeyId(longTermProfile: longTermProfile, credentials: credentialsINI) ?? ""

            let listed: IAM.ListAccessKeysResponse
            do {
                listed = try await iam.listAccessKeys(IAM.ListAccessKeysRequest())
            } catch {
                AppLogger.warning("Could not check access key age: \(error.localizedDescription)")
                return
            }

            let meta = listed.accessKeyMetadata

            let extras = meta.filter { $0.accessKeyId != keysINI }
            if meta.count > 1 {
                let lines = extras.map { key -> String in
                    let id = key.accessKeyId ?? "?"
                    let status = key.status == .inactive ? "Deactivated" : String(describing: key.status)
                    return "• \(id) (\(status))"
                }
                await alertInformative(
                    title: "Multiple access keys",
                    message:
                        "Only one active key is recommended.\nCurrent key in use:\n\(keysINI)\n\nExtra keys:\n\(lines.joined(separator: "\n"))"
                )

                for key in extras {
                    guard let kid = key.accessKeyId else { continue }
                    let isDeactivated = key.status == .inactive
                    let statusText = isDeactivated ? "Deactivated" : String(describing: key.status)
                    let choice: ExtraKeyChoice
                    switch prefs.extraIAMKeyPolicy {
                    case .prompt:
                        choice = await promptExtraKeyAction(
                            keyId: kid,
                            statusLabel: statusText,
                            isDeactivated: isDeactivated
                        )
                    case .deactivate:
                        // Already inactive — don't re-issue an IAM no-op or pop "Already deactivated".
                        choice = isDeactivated ? .skip : .deactivate
                    case .delete:
                        choice = .delete
                    }
                    switch choice {
                    case .skip:
                        continue
                    case .delete:
                        do {
                            _ = try await iam.deleteAccessKey(IAM.DeleteAccessKeyRequest(accessKeyId: kid))
                            AppLogger.info("Deleted access key \(kid)")
                            UserNotificationsService.shared.notifyInfo(title: "Key deleted", body: kid)
                        } catch {
                            await alertInformative(title: "Delete failed", message: error.localizedDescription)
                        }
                    case .deactivate:
                        if key.status == .inactive {
                            await alertInformative(title: "Already deactivated", message: kid)
                            continue
                        }
                        let ok = await confirmDanger(
                            title: "Deactivate key?",
                            message: "Deactivate \(kid)? You can re‑activate it in the AWS console if needed.",
                            confirmButton: "Deactivate"
                        )
                        guard ok else { continue }
                        do {
                            _ = try await iam.updateAccessKey(
                                IAM.UpdateAccessKeyRequest(accessKeyId: kid, status: .inactive)
                            )
                            AppLogger.info("Deactivated access key \(kid)")
                            await alertInformative(title: "Key deactivated", message: kid)
                        } catch {
                            await alertInformative(title: "Deactivate failed", message: error.localizedDescription)
                        }
                    }
                }
            }

            guard let match = meta.first(where: { $0.accessKeyId == keysINI }),
                  let created = match.createDate else {
                AppLogger.debug("Access key \(keysINI) not listed by IAM")
                return
            }

            let ageDays = max(0, Int(Date().timeIntervalSince(created) / 86_400))
            let limitDays = prefs.keyExpirationDays
            let warnDays = prefs.keyWarningDays
            let daysLeft = limitDays - ageDays

            if ageDays >= limitDays || daysLeft <= warnDays {
                let urgent = ageDays >= limitDays
                let retireSummary: String
                switch prefs.extraIAMKeyPolicy {
                case .prompt:
                    retireSummary = "prompt about the previous key (deactivate, delete, or skip), matching your Extra IAM keys preference"
                case .deactivate:
                    retireSummary = "deactivate the previous key after confirmation (Extra IAM keys preference)"
                case .delete:
                    retireSummary = "offer to delete the previous key after confirmation (Extra IAM keys preference)"
                }
                let rotate = await confirmDanger(
                    title: urgent ? "Key rotation required" : "Key rotation recommended",
                    message:
                        """
                        Profile: \(displayName)
                        Current key: \(keysINI)
                        Key age: \(ageDays) days (policy limit \(limitDays) days)

                        This will create a new key, update ~/.aws/credentials, \(retireSummary), \
                        and back up the old secret to ~/.aws/credentials.deactivated.
                        """,
                    confirmButton: urgent ? "Rotate Now" : "Rotate Key",
                    cancelTitle: "Not Now"
                )
                if rotate {
                    await rotateAccessKey(
                        iam: iam,
                        longTermProfile: longTermProfile,
                        oldAccessKeyId: keysINI,
                        extraIAMKeyPolicy: prefs.extraIAMKeyPolicy
                    )
                }
            } else {
                AppLogger.info("Access key age: \(ageDays) days")
            }
        }
    }

    private func rotateAccessKey(
        iam: IAM,
        longTermProfile: String,
        oldAccessKeyId: String,
        extraIAMKeyPolicy: ExtraIAMKeyPolicy
    ) async {
        guard var credentialsINI = try? AWSINIFile.load(url: MFAConstants.awsCredentialsURL) else {
            await alertInformative(title: "Rotation failed", message: "Could not read ~/.aws/credentials.")
            return
        }
        let displayName = ProfileNaming.displayName(longTermProfile: longTermProfile)
        do {
            var ltKeys = credentialsINI.mergedKeys(section: longTermProfile)
            let oldSecret = ltKeys["aws_secret_access_key"] ?? ""
            let preserved = AWSCredentialLogic.preservedMFAKeys(from: ltKeys)

            let created = try await iam.createAccessKey(IAM.CreateAccessKeyRequest())
            let newKey = created.accessKey
            let newId = newKey.accessKeyId
            let newSecret = newKey.secretAccessKey

            AppLogger.info("Created access key \(newId.prefix(8))…")

            try AWSCredentialLogic.backupDeactivatedKey(
                profile: longTermProfile,
                accessKeyId: oldAccessKeyId,
                secretAccessKey: oldSecret
            )

            ltKeys["aws_access_key_id"] = newId
            ltKeys["aws_secret_access_key"] = newSecret
            if let preserved {
                ltKeys[preserved.field] = preserved.value
            }
            credentialsINI.setSection(longTermProfile, merge: ltKeys)
            try credentialsINI.saveAtomic(to: MFAConstants.awsCredentialsURL)

            let choice: ExtraKeyChoice
            switch extraIAMKeyPolicy {
            case .prompt:
                choice = await promptExtraKeyAction(
                    keyId: oldAccessKeyId,
                    statusLabel: "Active",
                    isDeactivated: false
                )
            case .deactivate:
                choice = .deactivate
            case .delete:
                choice = .delete
            }

            switch choice {
            case .skip:
                AppLogger.info("Post-rotation: previous key \(oldAccessKeyId) left unchanged (Skip)")
                await alertInformative(
                    title: "Rotation complete",
                    message:
                        "Profile \(displayName) now uses \(newId).\nPrevious access key \(oldAccessKeyId) was left unchanged in IAM.\nIts secret was backed up to ~/.aws/credentials.deactivated."
                )
            case .deactivate:
                let ok = await confirmDanger(
                    title: "Deactivate previous access key?",
                    message:
                        "Profile \(displayName) now uses \(newId).\nDeactivate \(oldAccessKeyId) in IAM?",
                    confirmButton: "Deactivate",
                    cancelTitle: "Not Now"
                )
                guard ok else {
                    await alertInformative(
                        title: "Rotation complete",
                        message:
                            "Profile \(displayName) now uses \(newId).\nPrevious key \(oldAccessKeyId) is still active in IAM.\nIts secret was backed up to ~/.aws/credentials.deactivated."
                    )
                    return
                }
                do {
                    _ = try await iam.updateAccessKey(
                        IAM.UpdateAccessKeyRequest(accessKeyId: oldAccessKeyId, status: .inactive)
                    )
                    AppLogger.info("Deactivated old access key \(oldAccessKeyId)")
                    await alertInformative(
                        title: "Rotation complete",
                        message:
                            "Profile \(displayName) now uses \(newId).\nThe previous key was deactivated and backed up to ~/.aws/credentials.deactivated."
                    )
                } catch {
                    await alertInformative(title: "Deactivate failed", message: error.localizedDescription)
                }
            case .delete:
                do {
                    _ = try await iam.deleteAccessKey(IAM.DeleteAccessKeyRequest(accessKeyId: oldAccessKeyId))
                    AppLogger.info("Deleted old access key \(oldAccessKeyId)")
                    UserNotificationsService.shared.notifyInfo(
                        title: "Rotation complete",
                        body:
                            "Profile \(displayName) now uses \(newId). The previous key was removed from IAM and backed up to ~/.aws/credentials.deactivated."
                    )
                } catch {
                    await alertInformative(title: "Could not delete old key", message: error.localizedDescription)
                    AppLogger.error("delete old key after rotation: \(error.localizedDescription)")
                }
            }
        } catch {
            let desc = String(describing: error)
            if desc.contains("LimitExceeded") {
                await alertInformative(
                    title: "Cannot create another key",
                    message:
                        "AWS allows two access keys per IAM user. Delete or deactivate an unused key in IAM, then try again."
                )
            } else {
                await alertInformative(title: "Key rotation failed", message: error.localizedDescription)
            }
            AppLogger.error("rotateAccessKey: \(error.localizedDescription)")
        }
    }

    // MARK: - Alerts

    private enum ExtraKeyChoice {
        case skip
        case deactivate
        case delete
    }

    private func promptExtraKeyAction(
        keyId: String,
        statusLabel: String,
        isDeactivated: Bool
    ) async -> ExtraKeyChoice {
        await withCheckedContinuation { (cont: CheckedContinuation<ExtraKeyChoice, Never>) in
            NSApp.activate(ignoringOtherApps: true)
            let alert = NSAlert()
            alert.alertStyle = .informational
            alert.messageText = "Manage access key?"
            let actionHelp = isDeactivated
                ? "This key is already deactivated — it can be permanently deleted or skipped."
                : "Deactivate stops its use; delete removes it permanently."
            alert.informativeText = "Key \(keyId)\nStatus: \(statusLabel)\n\n\(actionHelp)"

            if isDeactivated {
                // Hide "Deactivate" — already inactive, so it's a no-op.
                alert.addButton(withTitle: "Delete…")
                alert.addButton(withTitle: "Skip")
                let r = alert.runModal()
                switch r {
                case .alertFirstButtonReturn:
                    cont.resume(returning: .delete)
                default:
                    cont.resume(returning: .skip)
                }
            } else {
                alert.addButton(withTitle: "Deactivate")
                alert.addButton(withTitle: "Delete…")
                alert.addButton(withTitle: "Skip")
                let r = alert.runModal()
                switch r {
                case .alertFirstButtonReturn:
                    cont.resume(returning: .deactivate)
                case .alertSecondButtonReturn:
                    cont.resume(returning: .delete)
                default:
                    cont.resume(returning: .skip)
                }
            }
        }
    }

    private func alertInformative(title: String, message: String) async {
        await withCheckedContinuation { (cont: CheckedContinuation<Void, Never>) in
            NSApp.activate(ignoringOtherApps: true)
            let alert = NSAlert()
            alert.alertStyle = .informational
            alert.messageText = title
            alert.informativeText = message
            alert.addButton(withTitle: "OK")
            alert.runModal()
            cont.resume()
        }
    }

    private func confirmDanger(title: String, message: String, confirmButton: String, cancelTitle: String = "Cancel") async -> Bool {
        await withCheckedContinuation { (cont: CheckedContinuation<Bool, Never>) in
            NSApp.activate(ignoringOtherApps: true)
            let alert = NSAlert()
            alert.alertStyle = .critical
            alert.messageText = title
            alert.informativeText = message
            alert.addButton(withTitle: confirmButton)
            alert.addButton(withTitle: cancelTitle)
            let r = alert.runModal()
            cont.resume(returning: r == .alertFirstButtonReturn)
        }
    }

    // MARK: - MFA serial discovery

    private enum DiscoveredMFASerial {
        /// User accepted (or there was exactly one device); caller should persist + use this serial.
        case picked(String)
        /// User cancelled the picker / manual prompt — abort sign-in cleanly.
        case cancelled
        /// No devices and no manual entry path makes sense; show "enable MFA in IAM first".
        case noDevices
        /// IAM has only non-TOTP devices (U2F / WebAuthn / SMS) which `sts:GetSessionToken`
        /// can't use. Surface a specific message so the user knows to register a virtual
        /// MFA in addition to their existing security key.
        case noTOTPDevices(droppedKinds: [String])
    }

    /// Try `IAM:ListMFADevices` first (the common case: AWS-recommended template grants
    /// it without MFA). On any failure, fall back to the manual ARN paste prompt with a
    /// hint explaining what happened so users in restrictive environments aren't lost.
    private static func autoDiscoverMFASerial(
        accessKeyId: String,
        secretAccessKey: String,
        profileDisplay: String,
        panel: MFAPanelController
    ) async -> DiscoveredMFASerial {
        do {
            let devices = try await AWSCloudCalls.listMFADevicesForCaller(
                accessKeyId: accessKeyId,
                secretAccessKey: secretAccessKey
            )
            if devices.isEmpty {
                AppLogger.info("Auto-discover: IAM:ListMFADevices returned 0 devices for \(profileDisplay).")
                return .noDevices
            }
            // U2F / WebAuthn / SMS devices show up in ListMFADevices but can't be
            // used with `sts:GetSessionToken`. Drop them so we never auto-pick or
            // present a security key as a TOTP option.
            let totp = devices.filter { AWSCredentialLogic.isTOTPCompatibleMFASerial($0) }
            let dropped = devices.filter { !AWSCredentialLogic.isTOTPCompatibleMFASerial($0) }
            if !dropped.isEmpty {
                let kinds = dropped.compactMap { AWSCredentialLogic.nonTOTPMFAKind($0) }
                AppLogger.info("Auto-discover: dropped \(dropped.count) non-TOTP device(s) for \(profileDisplay): \(kinds.joined(separator: ", "))")
            }
            if totp.isEmpty {
                let kinds = dropped.compactMap { AWSCredentialLogic.nonTOTPMFAKind($0) }
                return .noTOTPDevices(droppedKinds: kinds.isEmpty ? ["non-TOTP MFA"] : kinds)
            }
            if totp.count == 1 {
                AppLogger.info("Auto-discover: 1 TOTP device for \(profileDisplay).")
                return .picked(totp[0])
            }
            AppLogger.info("Auto-discover: \(totp.count) TOTP devices for \(profileDisplay); prompting user to choose.")
            guard let chosen = await panel.promptForMFADeviceChoice(profileDisplay: profileDisplay, devices: totp) else {
                return .cancelled
            }
            return .picked(chosen)
        } catch let AWSCloudCalls.ListMFADevicesError.accessDenied(detail) {
            AppLogger.warning("Auto-discover denied for \(profileDisplay): \(detail)")
            // The IAM policy doesn't allow ListMFADevices without MFA. Cleanly fall back to
            // the manual prompt; the cached serial will skip this on the next sign-in.
            let hint = "Auto-discovery requires `iam:ListMFADevices`, which your IAM policy denies for long-term keys. Paste the TOTP MFA device ARN once for \(profileDisplay) (must look like `arn:aws:iam::ACCT:mfa/USERNAME` — U2F / passkey ARNs aren't supported) and we'll cache it in ~/.aws/credentials so you won't be asked again."
            return await promptForTOTPSerial(panel: panel, profileDisplay: profileDisplay, initialHint: hint)
        } catch {
            AppLogger.warning("Auto-discover failed for \(profileDisplay): \(String(describing: error))")
            // Network / SDK error. Same fallback, slightly different copy.
            let hint = "Could not auto-discover the MFA device for \(profileDisplay). Paste the TOTP MFA ARN from IAM (Console → Security credentials → MFA → Authenticator app); we'll cache it for next time."
            return await promptForTOTPSerial(panel: panel, profileDisplay: profileDisplay, initialHint: hint)
        }
    }

    /// Manual ARN prompt with TOTP validation. Re-asks (with an explanation) if the
    /// user pastes a U2F / WebAuthn / SMS ARN, since `sts:GetSessionToken` can't use
    /// any of those.
    private static func promptForTOTPSerial(
        panel: MFAPanelController,
        profileDisplay: String,
        initialHint: String
    ) async -> DiscoveredMFASerial {
        var hint = initialHint
        while true {
            guard let entered = await panel.promptForMFARN(profileDisplay: profileDisplay, hint: hint) else {
                return .cancelled
            }
            let trimmed = entered.trimmingCharacters(in: .whitespacesAndNewlines)
            if trimmed.isEmpty { return .cancelled }
            if AWSCredentialLogic.isTOTPCompatibleMFASerial(trimmed) {
                return .picked(trimmed)
            }
            let kind = AWSCredentialLogic.nonTOTPMFAKind(trimmed) ?? "non-TOTP"
            AppLogger.warning("Manual MFA prompt: rejected \(kind) ARN for \(profileDisplay)")
            hint = "That looks like a \(kind) ARN, which can't be used with token-code sign-in. Paste a TOTP virtual or hardware MFA ARN instead — `arn:aws:iam::ACCT:mfa/USERNAME` (Authenticator app or hardware OTP token)."
        }
    }
}
