import AppKit
import Foundation
import UserNotifications

extension Notification.Name {
    /// Posted from the `UNUserNotificationCenterDelegate` when the user clicks a
    /// notification body or its "Sign in" action. `userInfo["longTerm"]: String`
    /// carries the long-term profile name so the app model can force a sign-in.
    static let awsMFASignInRequested = Notification.Name("awsMFASignInRequested")
}

/// Wraps `UNUserNotificationCenter` so the rest of the app can fire toast banners
/// without worrying about authorization state, sandbox/bundle quirks, or duplicate
/// delivery. All public methods are safe to call from the main actor.
@MainActor
final class UserNotificationsService {
    static let shared = UserNotificationsService()

    nonisolated static let categoryIdentifier = "AWS_MFA_SESSION"
    nonisolated static let signInActionIdentifier = "AWS_MFA_SIGN_IN_ACTION"

    /// `nil` until the first authorization callback completes.
    private(set) var authorizationStatus: UNAuthorizationStatus?
    /// Delivered notifications keyed by `(profile, kind, expirationKey)` so we never
    /// re-fire for the same session/expiration. Persisted to `UserDefaults`.
    private var deliveredKeys: Set<String>
    /// Last time a "rotation required" notification was sent for a profile (24h debounce).
    private var lastRotationNotice: [String: Date]

    private init() {
        deliveredKeys = AppPreferenceStorage.loadNotificationDeliveredKeys()
        lastRotationNotice = AppPreferenceStorage.loadNotificationRotationStamps()
    }

    /// Wire the delegate, register the actionable category, and request authorization.
    func bootstrap(delegate: UNUserNotificationCenterDelegate) {
        let center = UNUserNotificationCenter.current()
        center.delegate = delegate
        let signIn = UNNotificationAction(
            identifier: Self.signInActionIdentifier,
            title: "Sign in",
            options: [.foreground]
        )
        let category = UNNotificationCategory(
            identifier: Self.categoryIdentifier,
            actions: [signIn],
            intentIdentifiers: [],
            options: []
        )
        center.setNotificationCategories([category])

        center.requestAuthorization(options: [.alert, .sound]) { [weak self] granted, error in
            DispatchQueue.main.async {
                if let error {
                    AppLogger.warning("Notifications: authorization error \(error.localizedDescription)")
                }
                AppLogger.info("Notifications authorization: \(granted ? "granted" : "denied")")
                self?.refreshAuthorizationStatus()
            }
        }
        refreshAuthorizationStatus()
    }

    /// Re-read the current authorization decision. Cheap; called from the test path too.
    func refreshAuthorizationStatus(completion: ((UNAuthorizationStatus) -> Void)? = nil) {
        UNUserNotificationCenter.current().getNotificationSettings { settings in
            DispatchQueue.main.async { [weak self] in
                self?.authorizationStatus = settings.authorizationStatus
                completion?(settings.authorizationStatus)
            }
        }
    }

    @discardableResult
    func notifySessionExpiringSoon(longTerm: String, profile: String, expiration: Date, minutesLeft: Int) -> Bool {
        let key = dedupKey(.expiringSoon, profile: profile, expiration: expiration)
        guard !deliveredKeys.contains(key) else { return false }
        let title = "AWS session expiring soon"
        let body = "\(profile): about \(minutesLeft) minute\(minutesLeft == 1 ? "" : "s") left. Click to sign in."
        deliver(
            identifier: "expiring-\(profile)",
            title: title,
            body: body,
            longTerm: longTerm,
            kind: "expiringSoon"
        )
        recordDelivered(key)
        return true
    }

    @discardableResult
    func notifySessionExpired(longTerm: String, profile: String, expiration: Date) -> Bool {
        let key = dedupKey(.expired, profile: profile, expiration: expiration)
        guard !deliveredKeys.contains(key) else { return false }
        let title = "AWS session expired"
        let body = "\(profile): MFA session has expired. Click to sign in."
        deliver(
            identifier: "expired-\(profile)",
            title: title,
            body: body,
            longTerm: longTerm,
            kind: "expired"
        )
        recordDelivered(key)
        return true
    }

    @discardableResult
    func notifyRotationRequired(longTerm: String, profile: String, ageDays: Int, limitDays: Int) -> Bool {
        if let last = lastRotationNotice[profile],
           Date().timeIntervalSince(last) < 24 * 60 * 60 {
            return false
        }
        let title = "AWS access key rotation required"
        let body = "\(profile): key is \(ageDays) day\(ageDays == 1 ? "" : "s") old (limit \(limitDays)). Click to sign in and rotate."
        deliver(
            identifier: "rotation-\(profile)",
            title: title,
            body: body,
            longTerm: longTerm,
            kind: "rotation"
        )
        lastRotationNotice[profile] = Date()
        AppPreferenceStorage.saveNotificationRotationStamps(lastRotationNotice)
        return true
    }

    /// Fire a one-off informational toast. No sign-in action is attached (the
    /// notification carries no `longTerm`), so clicking the body just dismisses it.
    /// Useful for confirmations that don't fit any of the session/rotation flows
    /// (e.g. "Opened AWS Console for X").
    func notifyInfo(title: String, body: String) {
        deliver(
            identifier: "info-\(UUID().uuidString)",
            title: title,
            body: body,
            longTerm: nil,
            kind: "info"
        )
    }

    /// Always-fires test banner. Bypasses `deliveredKeys` so each click of the
    /// Settings → "Send test notification" button reliably produces a banner.
    /// Returns `false` if macOS notification authorization isn't granted; callers
    /// can use this to surface an alert / open System Settings.
    @discardableResult
    func deliverTest(onResult: @escaping (Bool) -> Void) -> Bool {
        // Synchronous best-effort using cached status; also re-checks live to
        // catch the very-first-run case where `authorizationStatus` is still nil.
        refreshAuthorizationStatus { [weak self] status in
            guard status == .authorized || status == .provisional else {
                AppLogger.warning("Notifications test skipped: status=\(status.rawValue) (not authorized)")
                onResult(false)
                return
            }
            self?.deliver(
                identifier: "aws-mfa-test-\(Int(Date().timeIntervalSince1970))",
                title: "AWS MFA Login — test notification",
                body: "If you can read this, banners are working. Click the notification to verify the action.",
                longTerm: nil,
                kind: "test"
            )
            onResult(true)
        }
        return true
    }

    private enum Kind: String { case expiringSoon, expired }

    private func dedupKey(_ kind: Kind, profile: String, expiration: Date) -> String {
        "\(kind.rawValue)#\(profile)#\(Int(expiration.timeIntervalSince1970))"
    }

    private func recordDelivered(_ key: String) {
        deliveredKeys.insert(key)
        if deliveredKeys.count > 200 {
            deliveredKeys = Set(deliveredKeys.prefix(100))
        }
        AppPreferenceStorage.saveNotificationDeliveredKeys(deliveredKeys)
    }

    private func deliver(
        identifier: String,
        title: String,
        body: String,
        longTerm: String?,
        kind: String
    ) {
        let content = UNMutableNotificationContent()
        content.title = title
        content.body = body
        content.sound = .default
        content.categoryIdentifier = Self.categoryIdentifier
        var info: [String: Any] = ["kind": kind]
        if let longTerm, !longTerm.isEmpty {
            info["longTerm"] = longTerm
        }
        content.userInfo = info

        let request = UNNotificationRequest(identifier: identifier, content: content, trigger: nil)
        UNUserNotificationCenter.current().add(request) { error in
            if let error {
                AppLogger.warning("Notifications: deliver failed (\(identifier)): \(error.localizedDescription)")
            }
        }
    }
}
