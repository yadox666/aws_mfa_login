import Foundation

/// Shared field-level format rules for AWS credential values.
///
/// Both the first-run onboarding panel and the Profile Editor validate against
/// these exact rules so the two flows never drift apart. Keeping this in one place
/// is what "keep the current account revisions" refers to — the checks are identical
/// no matter where a profile is created or edited.
enum CredentialValidation {
    /// AWS long-term access key ID: always starts with `AKIA`, followed by exactly 16
    /// uppercase letters or digits (total 20 characters).
    static let accessKeyIdPattern   = #"^AKIA[A-Z0-9]{16}$"#

    /// AWS secret access key: exactly 40 characters, alphanumeric plus `+` and `/`.
    static let secretKeyPattern     = #"^[A-Za-z0-9+/]{40}$"#

    /// Virtual MFA device ARN. U2F / hardware security keys use a different identifier
    /// format (bare serial number), so we accept only the `…:mfa/…` ARN pattern here.
    static let mfaDeviceArnPattern  = #"^arn:aws:iam::[0-9]{12}:mfa/[A-Za-z0-9+=,.@_\-/]+$"#

    static func matches(_ value: String, pattern: String) -> Bool {
        value.range(of: pattern, options: .regularExpression) != nil
    }

    /// Used to pre-filter `IAM:ListMFADevices` results — keeps only virtual MFA ARNs and
    /// discards U2F / hardware-token serial numbers.
    static func isMFAArn(_ s: String) -> Bool {
        matches(s, pattern: mfaDeviceArnPattern)
    }

    // MARK: - Single-field validation (used by the structured Profile Editor)

    /// Returns a human-readable error for a profile display name, or `nil` when valid.
    /// `existingDisplayNames` are the names already present in the credentials file so a
    /// brand-new profile can't silently collide with (and overwrite) another one.
    static func profileNameError(
        _ raw: String,
        existingDisplayNames: Set<String>
    ) -> String? {
        let name = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        if name.isEmpty {
            return "Profile name is required."
        }
        if name.hasSuffix(MFAConstants.longTermSuffix) {
            return "Don't include \"\(MFAConstants.longTermSuffix)\" — it's added automatically."
        }
        // Section headers can't contain the INI delimiters or whitespace, or the file
        // would be unparseable after we write it back.
        let illegal = CharacterSet(charactersIn: "[]")
        if name.rangeOfCharacter(from: illegal) != nil {
            return "Profile name can't contain '[' or ']'."
        }
        if name.rangeOfCharacter(from: .whitespacesAndNewlines) != nil {
            return "Profile name can't contain spaces."
        }
        if existingDisplayNames.contains(name) {
            return "A profile named \"\(name)\" already exists."
        }
        return nil
    }

    /// Returns a human-readable error for `aws_access_key_id`, or `nil` when valid.
    static func accessKeyIdError(_ raw: String) -> String? {
        let value = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        if value.isEmpty {
            return "Access key ID is required."
        }
        if MFAConstants.CredentialPlaceholders.all.contains(value) {
            return "Access key ID still contains a placeholder — replace it with your real key."
        }
        if !matches(value, pattern: accessKeyIdPattern) {
            return "Access key ID looks wrong — expected AKIA followed by 16 uppercase letters/digits (20 chars total)."
        }
        return nil
    }

    /// Returns a human-readable error for `aws_secret_access_key`, or `nil` when valid.
    static func secretAccessKeyError(_ raw: String) -> String? {
        let value = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        if value.isEmpty {
            return "Secret access key is required."
        }
        if MFAConstants.CredentialPlaceholders.all.contains(value) {
            return "Secret access key still contains a placeholder — replace it with your real secret."
        }
        if !matches(value, pattern: secretKeyPattern) {
            return "Secret access key looks wrong — expected 40 characters (letters, digits, + and /). Got \(value.count)."
        }
        return nil
    }

    /// Returns a human-readable error for a *non-empty* `aws_mfa_device`, or `nil` when
    /// valid. An empty value is not an error here — the caller decides whether to
    /// auto-discover the ARN via `IAM:ListMFADevices` instead.
    static func mfaDeviceError(_ raw: String) -> String? {
        let value = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !value.isEmpty else { return nil }
        if MFAConstants.CredentialPlaceholders.all.contains(value) {
            return "MFA device still contains a placeholder — replace it or leave it blank to auto-discover."
        }
        if !isMFAArn(value) {
            if let kind = AWSCredentialLogic.nonTOTPMFAKind(value) {
                return "\(kind) devices aren't supported — this app needs an authenticator-app (virtual TOTP) MFA device."
            }
            return "MFA device looks wrong — expected arn:aws:iam::NNNNNNNNNNNN:mfa/username."
        }
        return nil
    }

    // MARK: - Tolerant clipboard extraction

    /// Fields pulled out of an arbitrary pasted blob. Any of these may be `nil` when the
    /// source text didn't contain that piece — the Profile Editor fills whatever it finds
    /// and leaves the rest for the user.
    struct ExtractedProfile {
        var profileName: String?
        var accessKeyId: String?
        var secretAccessKey: String?
        var mfaDevice: String?

        var isEmpty: Bool {
            profileName == nil && accessKeyId == nil && secretAccessKey == nil && mfaDevice == nil
        }

        /// Human-readable list of what was found, for the confirmation banner.
        var importedLabels: [String] {
            var out: [String] = []
            if profileName != nil { out.append("profile name") }
            if accessKeyId != nil { out.append("access key ID") }
            if secretAccessKey != nil { out.append("secret access key") }
            if mfaDevice != nil { out.append("MFA device") }
            return out
        }
    }

    /// Pull profile fields out of *any* pasted text.
    ///
    /// IT teams send credentials in wildly different shapes: a clean `[name-long-term]`
    /// INI block (Password Pusher), or a human "AWS Virtual MFA Enrollment" message with
    /// `Account:` / `Device ARN:` lines and a paragraph of instructions around them. This
    /// scans for the recognizable pieces wherever they appear, so surrounding prose,
    /// numbering, and footer text are simply ignored.
    ///
    /// Strategy:
    ///  1. A strict INI section (if present) is authoritative — that's the exact format we
    ///     write ourselves and show in onboarding.
    ///  2. Anything still missing is back-filled by scanning the raw text for well-known
    ///     token shapes (`AKIA…`, `arn:…:mfa/…`) and labeled lines (`Account:`, etc.).
    static func extractProfile(from text: String) -> ExtractedProfile {
        var result = ExtractedProfile()

        // 1) Authoritative INI section (the parser already skips non-`key = value` prose).
        let ini = AWSINIFile(contents: text)
        if let section = ini.sections.first(where: {
            let k = ini.mergedKeys(section: $0.name)
            return k["aws_access_key_id"] != nil
                || k["aws_secret_access_key"] != nil
                || k["aws_mfa_device"] != nil
                || k["mfa_serial"] != nil
        }) {
            let k = ini.mergedKeys(section: section.name)
            result.profileName = trimmedNonEmpty(ProfileNaming.displayName(longTermProfile: section.name))
            result.accessKeyId = trimmedNonEmpty(k["aws_access_key_id"])
            result.secretAccessKey = trimmedNonEmpty(k["aws_secret_access_key"])
            result.mfaDevice = trimmedNonEmpty(k["aws_mfa_device"] ?? k["mfa_serial"])
        }

        // 2) Loose back-fill from the raw text for anything still missing.
        if result.mfaDevice == nil {
            result.mfaDevice = firstMatch(in: text, pattern: mfaDeviceArnPattern.trimmingAnchors)
        }
        if result.accessKeyId == nil {
            result.accessKeyId = firstMatch(in: text, pattern: #"AKIA[A-Z0-9]{16}"#)
        }
        if result.accessKeyId == nil {
            result.accessKeyId = labeledValue(in: text, keys: ["aws access key id", "access key id", "access key"])
        }
        if result.secretAccessKey == nil {
            result.secretAccessKey = labeledValue(in: text, keys: ["aws secret access key", "secret access key", "secret key", "secret"])
        }
        if result.profileName == nil {
            if let raw = labeledValue(in: text, keys: ["profile name", "profile", "account name", "account"]) {
                // A bare 12-digit value is an AWS account ID, not a usable profile name.
                let isAccountId = raw.count == 12 && raw.allSatisfy(\.isNumber)
                if !isAccountId {
                    result.profileName = trimmedNonEmpty(ProfileNaming.displayName(longTermProfile: raw))
                }
            }
        }

        return result
    }

    // MARK: Extraction helpers

    private static func trimmedNonEmpty(_ raw: String?) -> String? {
        guard let v = raw?.trimmingCharacters(in: .whitespacesAndNewlines), !v.isEmpty else { return nil }
        return v
    }

    private static func firstMatch(in text: String, pattern: String) -> String? {
        guard let range = text.range(of: pattern, options: .regularExpression) else { return nil }
        return String(text[range])
    }

    /// Find the value of a `key: value` or `key = value` line where the key (before the
    /// first `:` or `=`) matches one of `keys` (case-insensitive, `_` treated as space).
    private static func labeledValue(in text: String, keys: [String]) -> String? {
        let wanted = Set(keys.map { $0.lowercased() })
        for rawLine in text.split(whereSeparator: \.isNewline) {
            let line = String(rawLine)
            guard let sep = line.rangeOfCharacter(from: CharacterSet(charactersIn: ":=")) else { continue }
            let left = line[..<sep.lowerBound]
                .trimmingCharacters(in: .whitespaces)
                .lowercased()
                .replacingOccurrences(of: "_", with: " ")
            guard wanted.contains(left) else { continue }
            let value = line[sep.upperBound...].trimmingCharacters(in: .whitespaces)
            if !value.isEmpty { return value }
        }
        return nil
    }
}

private extension String {
    /// The stored patterns are anchored with `^…$` for whole-string validation; strip the
    /// anchors so the same pattern can match a token embedded in a larger blob.
    var trimmingAnchors: String {
        var s = self
        if s.hasPrefix("^") { s.removeFirst() }
        if s.hasSuffix("$") { s.removeLast() }
        return s
    }
}
