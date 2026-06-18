import Foundation

enum AWSCredentialLogic {
    static func longTermProfiles(from credentials: AWSINIFile) -> [String] {
        var names: [String] = []
        for (name, _) in credentials.sections {
            guard name.hasSuffix(MFAConstants.longTermSuffix) else { continue }
            let keys = credentials.mergedKeys(section: name)
            guard keys["aws_access_key_id"] != nil, keys["aws_secret_access_key"] != nil else { continue }
            let token = keys["aws_session_token"]?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
            guard token.isEmpty else { continue }
            names.append(name)
        }
        return names.sorted()
    }

    /// Validates profile exists as long-term; accepts display or full long-term name.
    static func validateProfiles(_ requested: [String], credentials: AWSINIFile) -> [String] {
        let longTerms = Set(longTermProfiles(from: credentials))
        let displayToLongTerm = Dictionary(uniqueKeysWithValues: longTerms.map {
            (ProfileNaming.displayName(longTermProfile: $0), $0)
        })
        var result: [String] = []
        for p in requested {
            let trimmed = p.trimmingCharacters(in: .whitespacesAndNewlines)
            if longTerms.contains(trimmed) {
                result.append(trimmed)
            } else if let lt = displayToLongTerm[trimmed] {
                result.append(lt)
            }
        }
        return result
    }

    static func sessionValidity(longTermProfile: String, credentials: AWSINIFile) -> (Bool, Date?) {
        let display = ProfileNaming.displayName(longTermProfile: longTermProfile)
        let keys = credentials.mergedKeys(section: display)
        guard let expStr = keys["expiration"]?.trimmingCharacters(in: .whitespacesAndNewlines), !expStr.isEmpty else {
            return (false, nil)
        }
        let formatter = DateFormatter()
        formatter.locale = Locale(identifier: "en_US_POSIX")
        formatter.timeZone = TimeZone(secondsFromGMT: 0)
        formatter.dateFormat = "yyyy-MM-dd HH:mm:ss"
        guard let date = formatter.date(from: expStr) else {
            return (false, nil)
        }
        let now = Date()
        return date > now ? (true, date) : (false, date)
    }

    /// Parse the 12-digit account ID from an MFA-device ARN, e.g.
    /// `arn:aws:iam::714967089364:mfa/yhansen` → `714967089364`. Returns `nil` for
    /// malformed or non-numeric ARNs.
    static func accountId(fromMFASerial serial: String) -> String? {
        let parts = serial.split(separator: ":", omittingEmptySubsequences: false)
        guard parts.count >= 5 else { return nil }
        let candidate = String(parts[4])
        guard candidate.count == 12, candidate.allSatisfy(\.isNumber) else { return nil }
        return candidate
    }

    static func mfaSerial(longTermProfile: String, config: AWSINIFile, credentials: AWSINIFile) -> String? {
        let section = ProfileNaming.configSectionName(forProfile: longTermProfile)
        let configKeys = config.mergedKeys(section: section)
        for key in ["mfa_serial", "aws_mfa_device"] {
            if let v = configKeys[key]?.trimmingCharacters(in: .whitespacesAndNewlines), !v.isEmpty {
                return v
            }
        }
        let credKeys = credentials.mergedKeys(section: longTermProfile)
        for key in ["mfa_serial", "aws_mfa_device"] {
            if let v = credKeys[key]?.trimmingCharacters(in: .whitespacesAndNewlines), !v.isEmpty {
                return v
            }
        }
        return nil
    }

    static func resolveRegion(longTermProfile: String, config: AWSINIFile) -> String {
        let section = ProfileNaming.configSectionName(forProfile: longTermProfile)
        if let r = config.mergedKeys(section: section)["region"]?.trimmingCharacters(in: .whitespacesAndNewlines), !r.isEmpty {
            return r
        }
        if let r = ProcessInfo.processInfo.environment["AWS_REGION"]?.trimmingCharacters(in: .whitespacesAndNewlines), !r.isEmpty {
            return r
        }
        if let r = ProcessInfo.processInfo.environment["AWS_DEFAULT_REGION"]?.trimmingCharacters(in: .whitespacesAndNewlines),
           !r.isEmpty {
            return r
        }
        return "us-east-1"
    }

    static func expirationString(from expiration: Date) -> String {
        let formatter = DateFormatter()
        formatter.locale = Locale(identifier: "en_US_POSIX")
        formatter.timeZone = TimeZone(secondsFromGMT: 0)
        formatter.dateFormat = "yyyy-MM-dd HH:mm:ss"
        return formatter.string(from: expiration)
    }

    static func backupDeactivatedKey(profile: String, accessKeyId: String, secretAccessKey: String) throws {
        var deactivated = try AWSINIFile.load(url: MFAConstants.deactivatedCredentialsURL)
        let stamp = AWSCredentialLogic.fileTimestamp()
        let sectionName = "\(profile)_deactivated_\(stamp)"
        let utcFormatter = DateFormatter()
        utcFormatter.locale = Locale(identifier: "en_US_POSIX")
        utcFormatter.timeZone = TimeZone(secondsFromGMT: 0)
        utcFormatter.dateFormat = "yyyy-MM-dd HH:mm:ss 'UTC'"
        deactivated.setSection(sectionName, merge: [
            "aws_access_key_id": accessKeyId,
            "aws_secret_access_key": secretAccessKey,
            "deactivated_at": utcFormatter.string(from: Date()),
            "original_profile": profile,
        ])
        try deactivated.saveAtomic(to: MFAConstants.deactivatedCredentialsURL)
    }

    private static func fileTimestamp() -> String {
        let f = DateFormatter()
        f.locale = Locale(identifier: "en_US_POSIX")
        f.timeZone = TimeZone.current
        f.dateFormat = "yyyyMMdd_HHmmss"
        return f.string(from: Date())
    }

    static func preservedMFAKeys(from keys: [String: String]) -> (field: String, value: String)? {
        for key in ["mfa_serial", "aws_mfa_device"] {
            if let v = keys[key]?.trimmingCharacters(in: .whitespacesAndNewlines), !v.isEmpty {
                return (key, v)
            }
        }
        return nil
    }

    static func mergeMFASession(
        into credentials: inout AWSINIFile,
        longTermProfile: String,
        stsCredentials: MFATemporaryCredentials
    ) throws {
        let display = ProfileNaming.displayName(longTermProfile: longTermProfile)
        let akid = stsCredentials.accessKeyId
        let secret = stsCredentials.secretAccessKey
        let token = stsCredentials.sessionToken
        let expirationDate = stsCredentials.expiration
        var merged: [String: String] = [:]
        merged["aws_access_key_id"] = akid
        merged["aws_secret_access_key"] = secret
        merged["aws_session_token"] = token
        merged["aws_security_token"] = token
        merged["expiration"] = expirationString(from: expirationDate)
        credentials.setSection(display, merge: merged)
        try credentials.saveAtomic(to: MFAConstants.awsCredentialsURL)
    }

    static func accessKeyId(longTermProfile: String, credentials: AWSINIFile) -> String? {
        credentials.mergedKeys(section: longTermProfile)["aws_access_key_id"]
    }

    static func secretAccessKey(longTermProfile: String, credentials: AWSINIFile) -> String? {
        credentials.mergedKeys(section: longTermProfile)["aws_secret_access_key"]
    }

    /// Cache an auto-discovered MFA device serial into the long-term section of
    /// `~/.aws/credentials` under the `aws_mfa_device` key (the same key the
    /// placeholder template uses, and the convention inherited from the `aws-mfa`
    /// Python tool this project descends from). The reader (`mfaSerial`) accepts
    /// both `aws_mfa_device` and `mfa_serial`, so existing files keep working.
    ///
    /// Writes through `AWSINIFile.saveAtomic`, which preserves section/key order and
    /// resets file permissions to `0600`. Returns the updated INI snapshot so the
    /// caller can keep using the in-memory copy without reloading from disk.
    @discardableResult
    static func persistMFASerial(
        longTermProfile: String,
        serial: String,
        credentials: inout AWSINIFile
    ) throws -> AWSINIFile {
        let trimmed = serial.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return credentials }
        credentials.setSection(longTermProfile, merge: ["aws_mfa_device": trimmed])
        try credentials.saveAtomic(to: MFAConstants.awsCredentialsURL)
        return credentials
    }

    /// True when `serial` can be used with `sts:GetSessionToken` (i.e. accepts a
    /// 6-digit TOTP code from an authenticator app or hardware OTP token).
    ///
    /// AWS MFA ARNs encode the device kind in their resource segment:
    ///   - Virtual / hardware OTP : `arn:aws:iam::ACCT:mfa/USERNAME`           ✅
    ///   - U2F security key       : `arn:aws:iam::ACCT:u2f/user/USERNAME/...`  ❌
    ///   - WebAuthn / passkey     : `arn:aws:iam::ACCT:webauthn/...`            ❌
    ///   - SMS (deprecated)       : `arn:aws:iam::ACCT:sms-mfa/...`             ❌
    ///
    /// Non-OTP devices can't satisfy `GetSessionToken`'s `--token-code` parameter
    /// (they need a WebAuthn challenge flow that this app doesn't drive), so we
    /// must filter them out of auto-discovery results and reject them when the
    /// user pastes one manually.
    ///
    /// Bare alphanumeric serials (hardware token serials like `GAHT12345678`)
    /// are accepted as-is — they're not ARNs, so the heuristic only applies to
    /// strings starting with `arn:`.
    static func isTOTPCompatibleMFASerial(_ serial: String) -> Bool {
        let trimmed = serial.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard !trimmed.isEmpty else { return false }
        guard trimmed.hasPrefix("arn:") else { return true }
        // The resource part lives after the 5th colon. Cheaper to substring-match
        // on the unambiguous resource separators we expect from AWS.
        return trimmed.contains(":mfa/")
            && !trimmed.contains(":u2f/")
            && !trimmed.contains(":webauthn/")
            && !trimmed.contains(":sms-mfa/")
    }

    /// Best-effort label for a non-TOTP MFA serial so error / log messages can say
    /// "U2F security key" instead of dumping the raw ARN twice. Returns `nil` when
    /// the serial looks like a regular OTP device (or isn't an ARN at all).
    static func nonTOTPMFAKind(_ serial: String) -> String? {
        let s = serial.lowercased()
        if s.contains(":u2f/") { return "U2F security key" }
        if s.contains(":webauthn/") { return "WebAuthn / passkey" }
        if s.contains(":sms-mfa/") { return "SMS MFA (deprecated)" }
        return nil
    }

    /// True when the long-term profile still contains any of the boilerplate placeholder
    /// values (`AKIA_KEY_HERE`, `YOUR_SECRET_HERE`, `MFA_ARN_HERE`) written by
    /// `editCredentialsFile()` for an empty `~/.aws/credentials`. Sign-in is refused in
    /// that case so the app never sends bogus values to STS.
    static func hasPlaceholderValues(
        longTermProfile: String,
        credentials: AWSINIFile,
        config: AWSINIFile
    ) -> Bool {
        let credKeys = credentials.mergedKeys(section: longTermProfile)
        if matchesPlaceholder(credKeys["aws_access_key_id"]) { return true }
        if matchesPlaceholder(credKeys["aws_secret_access_key"]) { return true }
        if matchesPlaceholder(credKeys["aws_mfa_device"]) { return true }
        if matchesPlaceholder(credKeys["mfa_serial"]) { return true }

        let configSection = ProfileNaming.configSectionName(forProfile: longTermProfile)
        let configKeys = config.mergedKeys(section: configSection)
        if matchesPlaceholder(configKeys["mfa_serial"]) { return true }
        if matchesPlaceholder(configKeys["aws_mfa_device"]) { return true }
        return false
    }

    private static func matchesPlaceholder(_ raw: String?) -> Bool {
        guard let trimmed = raw?.trimmingCharacters(in: .whitespacesAndNewlines), !trimmed.isEmpty else {
            return false
        }
        return MFAConstants.CredentialPlaceholders.all.contains(trimmed)
    }
}

enum AWSError: LocalizedError {
    case missingCredentialsFile
    case invalidCredentialResponse
    case authenticationFailed

    var errorDescription: String? {
        switch self {
        case .missingCredentialsFile:
            return "~/.aws/credentials was not found."
        case .invalidCredentialResponse:
            return "AWS returned an incomplete credential response."
        case .authenticationFailed:
            return "MFA authentication failed."
        }
    }
}
