import Foundation

/// Default handling for IAM keys that are not the current profile key—**including extra keys** on the user **and the key replaced after rotation** (`UserDefaults`).
enum ExtraIAMKeyPolicy: String, CaseIterable, Sendable {
    /// Three-button alert (Deactivate / Delete / Skip).
    case prompt
    /// Skip the chooser; run deactivate flow (still confirms per key).
    case deactivate
    /// Skip the chooser; run delete flow (still confirms per key).
    case delete

    var menuTitle: String {
        switch self {
        case .prompt:
            return "Ask each time"
        case .deactivate:
            return "Deactivate (default)"
        case .delete:
            return "Delete (default)"
        }
    }
}

struct AuthKeyMaintenancePreferences: Sendable {
    var keyExpirationDays: Int
    var keyWarningDays: Int
    var extraIAMKeyPolicy: ExtraIAMKeyPolicy
}

enum AppPreferenceStorage {
    static let sessionDurationSeconds = "AWSMFALogin.sessionDurationSeconds"
    static let awsKeyExpirationDays = "AWSMFALogin.awsKeyExpirationDays"
    static let awsKeyWarningDays = "AWSMFALogin.awsKeyWarningDays"
    static let extraIAMKeyPolicy = "AWSMFALogin.extraIAMKeyPolicy"

    /// STS `GetSessionToken` upper bound used by this app (matches common IAM MFA limits).
    static let sessionDurationMin = 900
    static let sessionDurationMax = 129_000

    static func loadSessionDurationSeconds() -> Int {
        let d = UserDefaults.standard
        guard d.object(forKey: sessionDurationSeconds) != nil else {
            return MFAConstants.defaultSessionDurationSeconds
        }
        let v = d.integer(forKey: sessionDurationSeconds)
        return clampSessionDuration(v)
    }

    static func saveSessionDurationSeconds(_ raw: Int) {
        UserDefaults.standard.set(clampSessionDuration(raw), forKey: sessionDurationSeconds)
    }

    static func clampSessionDuration(_ raw: Int) -> Int {
        min(max(raw, sessionDurationMin), sessionDurationMax)
    }

    /// IAM access-key age threshold for rotation prompts (upper bound enforced by this app).
    static let keyExpirationMinDays = 1
    static let keyExpirationMaxDays = 365

    static func clampKeyExpirationDays(_ raw: Int) -> Int {
        min(max(raw, keyExpirationMinDays), keyExpirationMaxDays)
    }

    /// Unset → `AWS_KEY_EXPIRATION_DAYS` env (clamped to **365 max**) → **365**.
    static func loadKeyExpirationDays() -> Int {
        let d = UserDefaults.standard
        if d.object(forKey: awsKeyExpirationDays) != nil {
            let v = d.integer(forKey: awsKeyExpirationDays)
            let clamped = clampKeyExpirationDays(v)
            if clamped != v {
                UserDefaults.standard.set(clamped, forKey: awsKeyExpirationDays)
            }
            return clamped
        }
        if let env = ProcessInfo.processInfo.environment["AWS_KEY_EXPIRATION_DAYS"],
           let parsed = Int(env), parsed > 0 {
            return clampKeyExpirationDays(parsed)
        }
        return 365
    }

    @discardableResult
    static func saveKeyExpirationDays(_ days: Int) -> Int {
        let clamped = clampKeyExpirationDays(days)
        UserDefaults.standard.set(clamped, forKey: awsKeyExpirationDays)
        return clamped
    }

    /// Unset → `AWS_KEY_WARNING_DAYS` env → 30.
    static func loadKeyWarningDays() -> Int {
        let d = UserDefaults.standard
        if d.object(forKey: awsKeyWarningDays) != nil {
            let v = d.integer(forKey: awsKeyWarningDays)
            return max(1, v)
        }
        if let env = ProcessInfo.processInfo.environment["AWS_KEY_WARNING_DAYS"],
           let parsed = Int(env), parsed > 0 {
            return parsed
        }
        return 30
    }

    static func saveKeyWarningDays(_ days: Int) {
        UserDefaults.standard.set(max(1, days), forKey: awsKeyWarningDays)
    }

    static func loadExtraIAMKeyPolicy() -> ExtraIAMKeyPolicy {
        guard let raw = UserDefaults.standard.string(forKey: extraIAMKeyPolicy),
              let p = ExtraIAMKeyPolicy(rawValue: raw) else {
            return .prompt
        }
        return p
    }

    static func saveExtraIAMKeyPolicy(_ policy: ExtraIAMKeyPolicy) {
        UserDefaults.standard.set(policy.rawValue, forKey: extraIAMKeyPolicy)
    }

    static let notificationsEnabledKey = "AWSMFALogin.notificationsEnabled"
    static let notificationsLeadMinutesKey = "AWSMFALogin.notificationsLeadMinutes"
    static let notificationsDeliveredKey = "AWSMFALogin.notificationsDeliveredKeys"
    static let notificationsRotationStampKey = "AWSMFALogin.notificationsRotationStamps"
    static let autoSignInOnExpireKey = "AWSMFALogin.autoSignInOnExpire"

    /// Default OFF — opt-in because it surfaces an MFA panel without an explicit click.
    static func loadAutoSignInOnExpire() -> Bool {
        let d = UserDefaults.standard
        guard d.object(forKey: autoSignInOnExpireKey) != nil else { return false }
        return d.bool(forKey: autoSignInOnExpireKey)
    }

    static func saveAutoSignInOnExpire(_ enabled: Bool) {
        UserDefaults.standard.set(enabled, forKey: autoSignInOnExpireKey)
    }

    /// Default ON; user can disable from Settings.
    static func loadNotificationsEnabled() -> Bool {
        let d = UserDefaults.standard
        guard d.object(forKey: notificationsEnabledKey) != nil else { return true }
        return d.bool(forKey: notificationsEnabledKey)
    }

    static func saveNotificationsEnabled(_ enabled: Bool) {
        UserDefaults.standard.set(enabled, forKey: notificationsEnabledKey)
    }

    /// Minutes before expiration at which the "expiring soon" notification fires.
    static let notificationsLeadMinutesMin = 1
    static let notificationsLeadMinutesMax = 120

    static func loadNotificationsLeadMinutes() -> Int {
        let d = UserDefaults.standard
        guard d.object(forKey: notificationsLeadMinutesKey) != nil else { return 15 }
        let raw = d.integer(forKey: notificationsLeadMinutesKey)
        return min(max(raw, notificationsLeadMinutesMin), notificationsLeadMinutesMax)
    }

    static func saveNotificationsLeadMinutes(_ minutes: Int) -> Int {
        let clamped = min(max(minutes, notificationsLeadMinutesMin), notificationsLeadMinutesMax)
        UserDefaults.standard.set(clamped, forKey: notificationsLeadMinutesKey)
        return clamped
    }

    static func loadNotificationDeliveredKeys() -> Set<String> {
        let arr = UserDefaults.standard.stringArray(forKey: notificationsDeliveredKey) ?? []
        return Set(arr)
    }

    static func saveNotificationDeliveredKeys(_ keys: Set<String>) {
        UserDefaults.standard.set(Array(keys), forKey: notificationsDeliveredKey)
    }

    static func loadNotificationRotationStamps() -> [String: Date] {
        guard let data = UserDefaults.standard.data(forKey: notificationsRotationStampKey) else { return [:] }
        return (try? JSONDecoder().decode([String: Date].self, from: data)) ?? [:]
    }

    static func saveNotificationRotationStamps(_ map: [String: Date]) {
        if let data = try? JSONEncoder().encode(map) {
            UserDefaults.standard.set(data, forKey: notificationsRotationStampKey)
        }
    }

    static let firstRunCompletedKey = "AWSMFALogin.firstRunCompleted"

    /// Returns `true` once the app has run at least once on this user account. Used to
    /// gate one-time bootstrap actions like enabling "Open at Login" by default — once
    /// it flips to `true`, subsequent launches respect whatever the user picked.
    static func loadFirstRunCompleted() -> Bool {
        UserDefaults.standard.bool(forKey: firstRunCompletedKey)
    }

    static func saveFirstRunCompleted(_ done: Bool) {
        UserDefaults.standard.set(done, forKey: firstRunCompletedKey)
    }

    static let profileMetadata = "AWSMFALogin.profileMetadata"

    /// Persisted metadata cache (account/user/key age per long-term profile).
    /// Stored in `UserDefaults` only — never includes secrets.
    static func loadProfileMetadata() -> [String: ProfileMetadata] {
        guard let data = UserDefaults.standard.data(forKey: profileMetadata) else { return [:] }
        do {
            return try JSONDecoder().decode([String: ProfileMetadata].self, from: data)
        } catch {
            return [:]
        }
    }

    static func saveProfileMetadata(_ map: [String: ProfileMetadata]) {
        do {
            let data = try JSONEncoder().encode(map)
            UserDefaults.standard.set(data, forKey: profileMetadata)
        } catch {
            // Encoding profile metadata should never fail; ignore on the rare path.
        }
    }
}

/// Per-profile identity & key-age info displayed in the menu (no secrets ever stored).
struct ProfileMetadata: Codable, Equatable, Sendable {
    var accountId: String?
    var userName: String?
    /// Long-term IAM access key id used by this profile (for display only).
    var accessKeyId: String?
    var keyCreatedAt: Date?
    /// Last time we successfully refreshed any of the above.
    var lastFetched: Date?

    var keyAgeDays: Int? {
        guard let created = keyCreatedAt else { return nil }
        let secs = Date().timeIntervalSince(created)
        return max(0, Int(secs / 86_400))
    }
}
