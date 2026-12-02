import AppKit
import Combine
import ServiceManagement
import SwiftUI
import UserNotifications

@main
struct AWSMFALoginApp: App {
    @NSApplicationDelegateAdaptor(AppDelegate.self) var appDelegate
    @StateObject private var model = AppModel()

    var body: some Scene {
        MenuBarExtra {
            MenuRootView()
                .environmentObject(model)
        } label: {
            // Reading `model.signedInCount` here makes the Scene re-evaluate
            // the label whenever profile state changes, so the badge tracks
            // sign-ins/expirations live without manual refresh plumbing.
            Image(nsImage: MenuBarStatusIcon.render(signedInCount: model.signedInCount))
                .accessibilityLabel("AWS MFA · \(model.signedInCount) signed in")
        }
        .menuBarExtraStyle(.menu)
    }
}

/// Renders the menu-bar status icon.
///
/// - Zero sessions: `exclamationmark.triangle.fill` (warning triangle) alone — immediately
///   signals that attention is needed without any digit that could be misread.
/// - 1–9 sessions: `key.horizontal.fill` + a small bold digit to the right.
/// - 10+ sessions: `key.horizontal.fill` + `9+`.
///
/// All variants are template images so macOS recolours them for dark/light appearance.
enum MenuBarStatusIcon {
    static func render(signedInCount: Int) -> NSImage {
        if signedInCount <= 0 {
            return renderWarning()
        }
        return renderKey(signedInCount: signedInCount)
    }

    /// Warning-triangle icon shown when no profiles are signed in.
    private static func renderWarning() -> NSImage {
        let config = NSImage.SymbolConfiguration(pointSize: 12, weight: .medium)
        guard let symbol = NSImage(
            systemSymbolName: "exclamationmark.triangle.fill",
            accessibilityDescription: "AWS MFA — no sessions active"
        )?.withSymbolConfiguration(config) else {
            return NSImage()
        }
        // SF Symbol images carry baseline padding that leaves blank space at the
        // bottom of the canvas. Trim any fully-transparent rows from the bottom
        // so the glyph sits flush against the menu bar without a visible gap.
        let trimmed = trimBottomTransparency(symbol) ?? symbol
        trimmed.isTemplate = true
        return trimmed
    }

    /// Returns a copy of `image` with fully-transparent rows cropped from the bottom.
    private static func trimBottomTransparency(_ image: NSImage) -> NSImage? {
        let size = image.size
        guard size.width > 0, size.height > 0 else { return nil }

        // Render into a bitmap context at 2× so we catch sub-point detail.
        let scale: CGFloat = 2
        let w = Int(size.width  * scale)
        let h = Int(size.height * scale)
        guard w > 0, h > 0 else { return nil }

        guard let ctx = CGContext(
            data: nil,
            width: w, height: h,
            bitsPerComponent: 8,
            bytesPerRow: w * 4,
            space: CGColorSpaceCreateDeviceRGB(),
            bitmapInfo: CGImageAlphaInfo.premultipliedLast.rawValue
        ) else { return nil }

        ctx.scaleBy(x: scale, y: scale)
        NSGraphicsContext.saveGraphicsState()
        let nsCtx = NSGraphicsContext(cgContext: ctx, flipped: false)
        NSGraphicsContext.current = nsCtx
        image.draw(in: NSRect(origin: .zero, size: size))
        NSGraphicsContext.restoreGraphicsState()

        guard let bitmap = ctx.data else { return nil }
        let pixels = bitmap.bindMemory(to: UInt8.self, capacity: w * h * 4)

        // Scan rows from the bottom upward; rows are stored bottom-up in a
        // non-flipped CG context, so row 0 is the bottom of the image.
        var firstOpaqueRowFromBottom = 0
        outer: for row in 0..<h {
            for col in 0..<w {
                let alpha = pixels[(row * w + col) * 4 + 3]
                if alpha > 4 {          // ignore near-zero anti-alias fringe
                    firstOpaqueRowFromBottom = row
                    break outer
                }
            }
        }

        guard firstOpaqueRowFromBottom > 0 else { return nil }   // nothing to trim

        // `firstOpaqueRowFromBottom` rows at the bottom are transparent — crop them.
        let cropHeightPts = size.height - CGFloat(firstOpaqueRowFromBottom) / scale
        guard cropHeightPts > 0 else { return nil }

        let cropRect = CGRect(x: 0, y: CGFloat(firstOpaqueRowFromBottom) / scale,
                              width: size.width, height: cropHeightPts)
        guard let cgFull = ctx.makeImage(),
              let cgCrop = cgFull.cropping(to: CGRect(
                  x: 0,
                  y: 0,                                         // already bottom-aligned
                  width: CGFloat(w),
                  height: CGFloat(h - firstOpaqueRowFromBottom)
              )) else { return nil }
        _ = cropRect   // used conceptually above; suppress unused warning

        let result = NSImage(cgImage: cgCrop,
                             size: NSSize(width: size.width, height: cropHeightPts))
        return result
    }

    /// Key icon with a tiny digit (or `9+`) badge to the right.
    private static func renderKey(signedInCount: Int) -> NSImage {
        let badgeText = signedInCount >= 10 ? "9+" : "\(signedInCount)"

        let symbolConfig = NSImage.SymbolConfiguration(pointSize: 14, weight: .regular)
        let baseSymbol = NSImage(
            systemSymbolName: "key.horizontal.fill",
            accessibilityDescription: "AWS MFA"
        )?.withSymbolConfiguration(symbolConfig) ?? NSImage()

        let symbolSize = baseSymbol.size
        let badgeAttrs: [NSAttributedString.Key: Any] = [
            .font: NSFont.systemFont(ofSize: 9, weight: .bold),
            // Template images use alpha as the mask; actual colour is chosen by AppKit.
            .foregroundColor: NSColor.black,
        ]
        let badgeSize = (badgeText as NSString).size(withAttributes: badgeAttrs)

        let spacing: CGFloat = 1
        let canvasWidth = ceil(symbolSize.width + spacing + badgeSize.width)
        let canvasHeight = ceil(max(symbolSize.height, badgeSize.height))
        let canvas = NSSize(width: canvasWidth, height: canvasHeight)

        let image = NSImage(size: canvas)
        image.lockFocus()
        defer { image.unlockFocus() }

        let symbolOriginY = (canvas.height - symbolSize.height) / 2
        baseSymbol.draw(in: NSRect(
            x: 0,
            y: symbolOriginY,
            width: symbolSize.width,
            height: symbolSize.height
        ))

        let badgeOrigin = NSPoint(
            x: symbolSize.width + spacing,
            y: (canvas.height - badgeSize.height) / 2 - 0.5
        )
        (badgeText as NSString).draw(at: badgeOrigin, withAttributes: badgeAttrs)

        image.isTemplate = true
        return image
    }
}

final class AppDelegate: NSObject, NSApplicationDelegate, UNUserNotificationCenterDelegate {
    func applicationDidFinishLaunching(_ notification: Notification) {
        NSApp.setActivationPolicy(.accessory)
        enforceSingleInstance()
        UserNotificationsService.shared.bootstrap(delegate: self)
        AppLogger.info("AWS MFA Login launched (v\(AppVersion.short) build \(AppVersion.build))")
        // Login items stay in the menu bar. Opening the app from Finder, Spotlight,
        // or Launchpad shows the window — including when a second launch replaces
        // this process — so a crowded menu bar is not a dead end.
        if Self.launchedAsLoginItem() {
            AppLogger.info("Launch source: login item")
        } else {
            AppLogger.info("Launch source: user")
            MainWindowRequest.request(.automaticLaunch)
        }
    }

    /// A second open (Finder, Spotlight, Launchpad) is delivered here when macOS
    /// reuses the running process instead of starting a new one.
    func applicationShouldHandleReopen(_ sender: NSApplication, hasVisibleWindows flag: Bool) -> Bool {
        MainWindowRequest.request(.userInvoked)
        return true
    }

    /// Closing the main window leaves the menu bar app running.
    func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool {
        false
    }

    /// `SMAppService` login items include `kAELaunchedAsLogInItem` ('lgit') on the open-application event.
    private static func launchedAsLoginItem() -> Bool {
        guard let event = NSAppleEventManager.shared().currentAppleEvent else { return false }
        guard event.eventID == kAEOpenApplication else { return false }
        let loginItemCode = AEKeyword(0x6C676974) // 'lgit'
        guard let prop = event.paramDescriptor(forKeyword: keyAEPropData) else { return false }
        return prop.enumCodeValue == loginItemCode || prop.typeCodeValue == loginItemCode
    }

    /// Show banners (and play sound) even while the menu bar app is in the foreground;
    /// without this delegate macOS suppresses notifications for active apps.
    func userNotificationCenter(
        _ center: UNUserNotificationCenter,
        willPresent notification: UNNotification,
        withCompletionHandler completionHandler: @escaping (UNNotificationPresentationOptions) -> Void
    ) {
        completionHandler([.banner, .sound, .list])
    }

    /// Map a click on the banner body or its "Sign in" action to a forced sign-in
    /// for the embedded long-term profile name. Posts a `Notification` so `AppModel`
    /// (which owns the orchestrator) can drive the sign-in on the main actor.
    func userNotificationCenter(
        _ center: UNUserNotificationCenter,
        didReceive response: UNNotificationResponse,
        withCompletionHandler completionHandler: @escaping () -> Void
    ) {
        let info = response.notification.request.content.userInfo
        let actionId = response.actionIdentifier
        let isClickOrAction =
            actionId == UNNotificationDefaultActionIdentifier
            || actionId == UserNotificationsService.signInActionIdentifier
        if isClickOrAction, let longTerm = info["longTerm"] as? String, !longTerm.isEmpty {
            DispatchQueue.main.async {
                NSApp.activate(ignoringOtherApps: true)
                NotificationCenter.default.post(
                    name: .awsMFASignInRequested,
                    object: nil,
                    userInfo: ["longTerm": longTerm]
                )
            }
        }
        completionHandler()
    }

    /// Terminate any prior running copies of this app so a new install/launch always replaces the old menu bar item.
    /// Matches by bundle identifier (preferred) and falls back to executable name (handles unbundled `swift run` builds and adhoc bundles with different IDs).
    private func enforceSingleInstance() {
        let myPID = ProcessInfo.processInfo.processIdentifier
        let myBundleID = Bundle.main.bundleIdentifier
        let myExecutable = Bundle.main.executableURL?.lastPathComponent ?? "AWSMFALogin"

        let others = NSWorkspace.shared.runningApplications.filter { app in
            guard app.processIdentifier != myPID else { return false }
            if let mid = myBundleID, let oid = app.bundleIdentifier, mid == oid {
                return true
            }
            if let url = app.executableURL, url.lastPathComponent == myExecutable {
                return true
            }
            return false
        }

        for app in others {
            let id = app.bundleIdentifier ?? app.executableURL?.lastPathComponent ?? "?"
            AppLogger.warning("Terminating prior instance pid=\(app.processIdentifier) id=\(id)")
            if !app.terminate() {
                _ = app.forceTerminate()
            }
        }
    }
}

/// App version helpers (resolved from `CFBundleShortVersionString` / `CFBundleVersion` at runtime; falls back when running unbundled via `swift run`).
enum AppVersion {
    static var short: String {
        (Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String) ?? "0.0.0-dev"
    }

    static var build: String {
        (Bundle.main.object(forInfoDictionaryKey: "CFBundleVersion") as? String) ?? "0"
    }

    static var displayName: String {
        (Bundle.main.object(forInfoDictionaryKey: "CFBundleDisplayName") as? String)
            ?? (Bundle.main.object(forInfoDictionaryKey: "CFBundleName") as? String)
            ?? "AWS MFA Login"
    }

    /// Single-line label for the Settings → About row.
    static var aboutLabel: String {
        "\(displayName) v\(short) (build \(build))"
    }
}

struct ProfileRow: Identifiable, Hashable {
    let longTermName: String
    let sessionValid: Bool
    let expiration: Date?

    /// Must change when session validity or expiry changes, or SwiftUI/`NSMenu` can keep stale submenu items (e.g. "Force new session" after expiry).
    var id: String {
        let expKey = expiration.map { String(Int($0.timeIntervalSince1970)) } ?? "none"
        return "\(longTermName)#\(sessionValid)#\(expKey)"
    }

    var displayName: String {
        ProfileNaming.displayName(longTermProfile: longTermName)
    }

    /// Visual session bucket for menu icons (matches Python expiration semantics).
    enum SessionBucket: Sendable {
        case active
        case expired
        case needsSignIn
    }

    var sessionBucket: SessionBucket {
        if sessionValid { return .active }
        if expiration != nil { return .expired }
        return .needsSignIn
    }

    var statusSymbolName: String {
        switch sessionBucket {
        case .active:
            return "checkmark.circle.fill"
        case .expired:
            return "exclamationmark.circle.fill"
        case .needsSignIn:
            return "circle"
        }
    }

    var statusSymbolColor: Color {
        switch sessionBucket {
        case .active:
            return Color(nsColor: .systemGreen)
        case .expired:
            return Color(nsColor: .systemOrange)
        case .needsSignIn:
            return Color(nsColor: .secondaryLabelColor)
        }
    }

    /// `MenuBarExtra(.menu)` drops SwiftUI images from nested `Menu` labels on
    /// some macOS releases. Emoji remain visible in the native NSMenu title.
    var menuStatusIndicator: String {
        sessionValid ? "🟢" : "🔴"
    }

    var statusLabel: String {
        if sessionValid, let exp = expiration {
            let secs = Int(max(0, exp.timeIntervalSinceNow))
            let h = secs / 3600
            let m = (secs % 3600) / 60
            return "Signed in · \(h)h \(m)m left"
        }
        if !sessionValid, expiration != nil {
            return "Session expired — sign in again"
        }
        return "Not signed in — MFA session missing"
    }
}

@MainActor
final class AppModel: ObservableObject {
    @Published private(set) var profiles: [ProfileRow] = []
    @Published var banner: String?
    /// True when `~/.aws/credentials` is absent (separate from other banners).
    @Published private(set) var credentialsFileMissing = false
    @Published var isWorking = false

    /// Persisted MFA STS duration (seconds).
    @Published var sessionDurationSeconds: Int
    /// Persisted IAM access-key age limit before rotation is required (days).
    @Published var awsKeyExpirationDays: Int
    /// Persisted “warn within” window before that limit (days).
    @Published var awsKeyWarningDays: Int
    /// How to handle **extra** IAM keys and the **previous** key after rotation.
    @Published var extraIAMKeyPolicy: ExtraIAMKeyPolicy

    /// Per-profile identity + key-age cache, keyed by long-term profile name.
    @Published private(set) var metadataByLongTerm: [String: ProfileMetadata] = [:]

    /// Toggle for macOS toast banners (session expiring/expired/rotation).
    @Published var notificationsEnabled: Bool {
        didSet { AppPreferenceStorage.saveNotificationsEnabled(notificationsEnabled) }
    }
    /// Minutes before session expiration at which to fire the "expiring soon" banner.
    @Published var notificationsLeadMinutes: Int

    /// When true, the per-minute poll opens the MFA panel the moment a session expires
    /// (once per `(profile, expiration)` pair, dedup'd in-memory for the current run).
    @Published var autoSignInOnExpire: Bool {
        didSet { AppPreferenceStorage.saveAutoSignInOnExpire(autoSignInOnExpire) }
    }
    /// In-memory dedup so a single expired session doesn't re-prompt every minute if the user cancels.
    private var autoSignInDeliveredKeys: Set<String> = []

    @Published var openAtLogin = false {
        didSet {
            guard !suppressOpenAtLoginApply else { return }
            persistOpenAtLogin(openAtLogin)
        }
    }

    private let orchestrator = AuthenticationOrchestrator()
    private let mainWindowController = MainWindowController()
    private var suppressOpenAtLoginApply = false
    private var credentialPoll: AnyCancellable?
    private var lifecycleCancellables = Set<AnyCancellable>()
    /// Throttle refreshes fired from `NSMenu.didBeginTrackingNotification` (submenus fire often).
    private var lastMenuTrackingCredentialRefresh = Date.distantPast
    /// Per-profile in-flight metadata fetch task (avoids concurrent duplicate calls).
    private var metadataFetchTasks: [String: Task<Void, Never>] = [:]
    /// Minimum interval between user-driven metadata refreshes (icon click / app active /
    /// menu open). The 60s timer NEVER triggers metadata refreshes — only the local file
    /// is re-read for session-validity / banner / notification logic.
    private let metadataFreshness: TimeInterval = 60

    /// Number of profiles whose MFA session is currently valid. Drives the
    /// little digit badge rendered next to the menu-bar key icon.
    var signedInCount: Int {
        profiles.reduce(0) { $0 + ($1.sessionValid ? 1 : 0) }
    }

    var authKeyMaintenancePreferences: AuthKeyMaintenancePreferences {
        AuthKeyMaintenancePreferences(
            keyExpirationDays: awsKeyExpirationDays,
            keyWarningDays: awsKeyWarningDays,
            extraIAMKeyPolicy: extraIAMKeyPolicy
        )
    }

    init() {
        sessionDurationSeconds = AppPreferenceStorage.loadSessionDurationSeconds()
        awsKeyExpirationDays = AppPreferenceStorage.loadKeyExpirationDays()
        awsKeyWarningDays = AppPreferenceStorage.loadKeyWarningDays()
        extraIAMKeyPolicy = AppPreferenceStorage.loadExtraIAMKeyPolicy()
        metadataByLongTerm = AppPreferenceStorage.loadProfileMetadata()
        notificationsEnabled = AppPreferenceStorage.loadNotificationsEnabled()
        notificationsLeadMinutes = AppPreferenceStorage.loadNotificationsLeadMinutes()
        autoSignInOnExpire = AppPreferenceStorage.loadAutoSignInOnExpire()

        refreshProfiles(clearBanner: false)
        syncOpenAtLoginFromService()
        enableOpenAtLoginIfFirstRun()
        credentialPoll = Timer.publish(every: 60, on: .main, in: .common)
            .autoconnect()
            .sink { [weak self] _ in
                self?.refreshProfiles(clearBanner: false)
            }

        NotificationCenter.default.publisher(for: NSApplication.didBecomeActiveNotification)
            .receive(on: RunLoop.main)
            .sink { [weak self] _ in
                // User-driven event: also refresh AWS metadata (subject to 60s throttle).
                self?.refreshProfiles(clearBanner: false, refreshMetadata: true)
                self?.syncOpenAtLoginFromService()
                // If an MFA / ARN / picker dialog is open but buried under
                // other windows, this reactivation is the user telling us
                // "I'm here, show me what you wanted from me".
                self?.orchestrator.bringMFAPanelToFront()
            }
            .store(in: &lifecycleCancellables)

        NotificationCenter.default.publisher(for: NSMenu.didBeginTrackingNotification)
            .receive(on: RunLoop.main)
            .sink { [weak self] _ in
                self?.refreshCredentialsAfterMenuInteraction()
                // Same idea on menu open — the menu-bar icon click is often
                // the user's first attempt to find the dialog they lost.
                self?.orchestrator.bringMFAPanelToFront()
            }
            .store(in: &lifecycleCancellables)

        NotificationCenter.default.publisher(for: .awsMFASignInRequested)
            .receive(on: RunLoop.main)
            .sink { [weak self] note in
                guard let self,
                      let longTerm = note.userInfo?["longTerm"] as? String,
                      !longTerm.isEmpty else { return }
                AppLogger.info("Notification click: forced sign-in for \(longTerm)")
                self.signIn(longTerm: longTerm, force: true)
            }
            .store(in: &lifecycleCancellables)

        // After the user saves credentials in the onboarding panel, re-read the file
        // and refresh metadata immediately (equivalent to a sign-in trigger).
        NotificationCenter.default.publisher(for: .awsMFACredentialsSaved)
            .receive(on: RunLoop.main)
            .sink { [weak self] _ in
                self?.refreshProfiles(clearBanner: true, refreshMetadata: true)
            }
            .store(in: &lifecycleCancellables)

        // "Open credentials file instead" button in the onboarding panel.
        NotificationCenter.default.publisher(for: .awsMFAOpenCredentialsFile)
            .receive(on: RunLoop.main)
            .sink { [weak self] _ in
                self?.editCredentialsFile()
            }
            .store(in: &lifecycleCancellables)

        NotificationCenter.default.publisher(for: .awsMFAShowMainWindow)
            .receive(on: RunLoop.main)
            .sink { [weak self] _ in
                self?.fulfillMainWindowRequest()
            }
            .store(in: &lifecycleCancellables)

        // `applicationDidFinishLaunching` can run before this model exists. The request
        // stays queued, and this drain presents the window once we can.
        if MainWindowRequest.pending != nil {
            DispatchQueue.main.async { [weak self] in
                self?.fulfillMainWindowRequest()
            }
        }
    }

    private func fulfillMainWindowRequest() {
        guard let presentation = MainWindowRequest.pending else { return }
        MainWindowRequest.pending = nil
        showMainWindow(presentation: presentation)
    }

    /// Present the profiles window. A user request always takes keyboard focus.
    /// An automatic launch leaves an already-visible setup or MFA panel in front.
    func showMainWindow(presentation: MainWindowPresentation = .userInvoked) {
        let othersVisible = NSApp.windows.contains { $0.isVisible && $0 !== mainWindowController.visibleWindow }
        let makeKey = presentation == .userInvoked || !othersVisible
        mainWindowController.show(model: self, makeKey: makeKey)
    }

    /// Re-read `~/.aws/credentials` when the user opens a menu (throttled; submenus fire often).
    /// Also kicks off an AWS metadata refresh — the 60s `metadataFreshness` throttle inside
    /// `refreshMetadataIfStale` keeps rapid menu re-opens from spamming the API.
    private func refreshCredentialsAfterMenuInteraction() {
        let now = Date()
        if now.timeIntervalSince(lastMenuTrackingCredentialRefresh) < 0.2 {
            return
        }
        lastMenuTrackingCredentialRefresh = now
        refreshProfiles(clearBanner: false, refreshMetadata: true)
    }

    /// Re-read `~/.aws/credentials`, recompute session validity, fire notification triggers.
    /// Set `refreshMetadata: true` to also kick off `STS:GetCallerIdentity + IAM:ListAccessKeys`
    /// for each profile. The recurring 60s timer always uses `false`; AWS calls only happen
    /// on user-driven events (app active, icon click / menu open, after sign-in).
    func refreshProfiles(clearBanner: Bool = false, refreshMetadata: Bool = false) {
        if clearBanner {
            banner = nil
        }
        guard FileManager.default.fileExists(atPath: MFAConstants.awsCredentialsURL.path) else {
            profiles = []
            credentialsFileMissing = true
            banner = nil
            showOnboardingIfNeeded()
            return
        }
        credentialsFileMissing = false
        do {
            let cred = try AWSINIFile.load(url: MFAConstants.awsCredentialsURL)
            let names = AWSCredentialLogic.longTermProfiles(from: cred)
            profiles = names.map { lt in
                let (ok, exp) = AWSCredentialLogic.sessionValidity(longTermProfile: lt, credentials: cred)
                return ProfileRow(longTermName: lt, sessionValid: ok, expiration: exp)
            }
            if refreshMetadata {
                for lt in names {
                    refreshMetadataIfStale(longTerm: lt, credentials: cred, force: false)
                }
            }
            evaluateNotificationTriggers()
            showOnboardingIfNeeded()
        } catch {
            banner = error.localizedDescription
        }
    }

    /// Show the credential-onboarding welcome panel when there are no usable long-term
    /// profiles. Re-shown every launch until the user has at least one valid profile —
    /// no `firstRunCompleted` gate, so a user who deletes their credentials file gets
    /// guided back through setup automatically.
    private func showOnboardingIfNeeded() {
        guard profiles.isEmpty else { return }
        CredentialOnboardingController.shared.show {
            // On dismiss (Save or close), re-read the credentials file so the
            // menu bar icon and profile list update immediately.
            Task { @MainActor [weak self] in
                self?.refreshProfiles(clearBanner: true, refreshMetadata: true)
            }
        }
    }

    /// Fire toast banners for any session that is expiring, has just expired,
    /// or has an access key past its rotation policy. Also drives the optional
    /// "auto sign-in on expire" flow. Called once per refresh tick.
    private func evaluateNotificationTriggers() {
        let leadSeconds = TimeInterval(notificationsLeadMinutes * 60)
        let now = Date()
        var autoTriggeredThisTick = false

        for row in profiles {
            let display = row.displayName
            if let exp = row.expiration {
                if row.sessionValid {
                    if notificationsEnabled {
                        let secsLeft = exp.timeIntervalSince(now)
                        if secsLeft > 0, secsLeft <= leadSeconds {
                            let minutesLeft = max(1, Int(ceil(secsLeft / 60)))
                            UserNotificationsService.shared.notifySessionExpiringSoon(
                                longTerm: row.longTermName,
                                profile: display,
                                expiration: exp,
                                minutesLeft: minutesLeft
                            )
                        }
                    }
                } else {
                    if notificationsEnabled {
                        UserNotificationsService.shared.notifySessionExpired(
                            longTerm: row.longTermName,
                            profile: display,
                            expiration: exp
                        )
                    }

                    if autoSignInOnExpire, !autoTriggeredThisTick, !isWorking {
                        let key = "\(row.longTermName)#\(Int(exp.timeIntervalSince1970))"
                        if !autoSignInDeliveredKeys.contains(key) {
                            autoSignInDeliveredKeys.insert(key)
                            autoTriggeredThisTick = true
                            AppLogger.info("Auto sign-in: opening MFA panel for expired profile \(display)")
                            NSApp.activate(ignoringOtherApps: true)
                            signIn(longTerm: row.longTermName, force: false)
                        }
                    }
                }
            }

            if notificationsEnabled,
               let age = metadataByLongTerm[row.longTermName]?.keyAgeDays,
               age >= awsKeyExpirationDays {
                UserNotificationsService.shared.notifyRotationRequired(
                    longTerm: row.longTermName,
                    profile: display,
                    ageDays: age,
                    limitDays: awsKeyExpirationDays
                )
            }
        }
    }

    /// Spawn a background fetch of identity + key-age info for a profile.
    /// Throttled by `metadataFreshness`; pass `force: true` to bypass (e.g. right after a successful sign-in).
    func refreshMetadataIfStale(longTerm: String, credentials: AWSINIFile, force: Bool) {
        if !force,
           let cached = metadataByLongTerm[longTerm]?.lastFetched,
           Date().timeIntervalSince(cached) < metadataFreshness {
            return
        }
        if metadataFetchTasks[longTerm] != nil { return }

        let configINI = (try? AWSINIFile.load(url: MFAConstants.awsConfigURL)) ?? AWSINIFile()
        let region = AWSCredentialLogic.resolveRegion(longTermProfile: longTerm, config: configINI)
        guard let akid = AWSCredentialLogic.accessKeyId(longTermProfile: longTerm, credentials: credentials),
              let secret = AWSCredentialLogic.secretAccessKey(longTermProfile: longTerm, credentials: credentials) else {
            return
        }

        let display = ProfileNaming.displayName(longTermProfile: longTerm)
        let sessionKeys = credentials.mergedKeys(section: display)
        let sessionToken: String? = {
            let raw = sessionKeys["aws_session_token"]?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
            return raw.isEmpty ? nil : raw
        }()
        let sessionAccessKeyId = sessionKeys["aws_access_key_id"]?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
        let sessionSecret = sessionKeys["aws_secret_access_key"]?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
        let useSession = sessionToken != nil && !sessionAccessKeyId.isEmpty && !sessionSecret.isEmpty

        let callAccessKeyId = useSession ? sessionAccessKeyId : akid
        let callSecret = useSession ? sessionSecret : secret
        let callToken = useSession ? sessionToken : nil

        let task = Task { [weak self] in
            let fetched = await AWSCloudCalls.fetchProfileMetadata(
                region: region,
                accessKeyId: callAccessKeyId,
                secretAccessKey: callSecret,
                sessionToken: callToken,
                currentAccessKeyId: akid
            )
            await MainActor.run {
                guard let self else { return }
                self.metadataFetchTasks[longTerm] = nil
                var existing = self.metadataByLongTerm[longTerm] ?? ProfileMetadata()
                if let v = fetched.accountId { existing.accountId = v }
                if let v = fetched.userName { existing.userName = v }
                if let v = fetched.accessKeyId { existing.accessKeyId = v }
                if let v = fetched.keyCreatedAt { existing.keyCreatedAt = v }
                existing.lastFetched = fetched.lastFetched
                self.metadataByLongTerm[longTerm] = existing
                AppPreferenceStorage.saveProfileMetadata(self.metadataByLongTerm)
            }
        }
        metadataFetchTasks[longTerm] = task
    }

    /// Force a metadata refresh for a single profile (e.g. right after a successful sign-in).
    private func forceMetadataRefresh(longTerm: String) {
        guard let cred = try? AWSINIFile.load(url: MFAConstants.awsCredentialsURL) else { return }
        refreshMetadataIfStale(longTerm: longTerm, credentials: cred, force: true)
    }

    func signIn(longTerm: String, force: Bool = false) {
        guard !isWorking else { return }
        isWorking = true
        banner = nil
        Task {
            let result = await orchestrator.authenticateProfile(
                longTermProfile: longTerm,
                force: force,
                durationSeconds: sessionDurationSeconds,
                allowSkip: false,
                keyMaintenance: authKeyMaintenancePreferences
            )
            applyAuthBanner(result, longTerm: longTerm)
            isWorking = false
            refreshProfiles(clearBanner: false)
            forceMetadataRefresh(longTerm: longTerm)
        }
    }

    func closeSession(longTerm: String) {
        guard !isWorking else { return }
        let display = ProfileNaming.displayName(longTermProfile: longTerm)
        let alert = NSAlert()
        alert.messageText = "Close MFA session?"
        alert.informativeText = """
        Remove the temporary credentials for \(display) from ~/.aws/credentials? \
        The long-term profile will be preserved.
        """
        alert.alertStyle = .warning
        alert.addButton(withTitle: "Close Session")
        alert.addButton(withTitle: "Cancel")
        alert.buttons.first?.hasDestructiveAction = true
        NSApp.activate(ignoringOtherApps: true)
        guard alert.runModal() == .alertFirstButtonReturn else { return }

        do {
            var credentials = try AWSINIFile.load(url: MFAConstants.awsCredentialsURL)
            if credentials.removeSection(display) {
                try credentials.saveAtomic(to: MFAConstants.awsCredentialsURL)
            }
            banner = "Session closed for \(display)."
            refreshProfiles(clearBanner: false)
            UserNotificationsService.shared.notifyInfo(
                title: "Session closed for \(display)",
                body: "Temporary MFA credentials were removed."
            )
        } catch {
            banner = "Could not close session: \(error.localizedDescription)"
        }
    }

    func signInAll() {
        guard !isWorking else { return }
        isWorking = true
        banner = nil
        Task {
            defer {
                isWorking = false
                refreshProfiles(clearBanner: false)
            }
            guard FileManager.default.fileExists(atPath: MFAConstants.awsCredentialsURL.path) else {
                banner = AWSError.missingCredentialsFile.localizedDescription
                return
            }
            do {
                let cred = try AWSINIFile.load(url: MFAConstants.awsCredentialsURL)
                let names = AWSCredentialLogic.longTermProfiles(from: cred)
                if names.isEmpty {
                    banner = "No profiles ending with \"\(MFAConstants.longTermSuffix)\"."
                    return
                }
                for (index, lt) in names.enumerated() {
                    let result = await orchestrator.authenticateProfile(
                        longTermProfile: lt,
                        force: false,
                        durationSeconds: sessionDurationSeconds,
                        allowSkip: true,
                        keyMaintenance: authKeyMaintenancePreferences
                    )
                    switch result {
                    case .skippedUser:
                        continue
                    case .failed(let msg):
                        banner = msg
                        return
                    case let .authenticated(summary):
                        let display = ProfileNaming.displayName(longTermProfile: lt)
                        UserNotificationsService.shared.notifyInfo(
                            title: "Signed in to \(display)",
                            body: summary
                        )
                        forceMetadataRefresh(longTerm: lt)
                        // Give the toast a moment to render in the corner
                        // before we open the next profile's MFA panel and
                        // steal user focus.
                        if index < names.count - 1 {
                            try? await Task.sleep(nanoseconds: 700_000_000)
                        }
                    case .skippedValid:
                        forceMetadataRefresh(longTerm: lt)
                    }
                }
                banner = "Finished signing in to all profiles."
            } catch {
                banner = error.localizedDescription
            }
        }
    }

    func revealAWSFolder() {
        let dir = MFAConstants.awsCredentialsURL.deletingLastPathComponent()
        NSWorkspace.shared.activateFileViewerSelecting([dir])
    }

    /// Open the structured Profile Editor (add / edit / delete profiles). On dismiss we
    /// re-read the credentials file so the menu reflects any changes immediately. Saves
    /// and deletes also post `.awsMFACredentialsSaved`, which refreshes live while the
    /// window stays open.
    func showProfileEditor() {
        ProfileEditorController.shared.show {
            Task { @MainActor [weak self] in
                self?.refreshProfiles(clearBanner: true, refreshMetadata: true)
            }
        }
    }

    /// Open `~/.aws/credentials` in the user's default text editor. If the file (or the
    /// `~/.aws` directory) does not exist, create them first and seed the credentials
    /// file with `MFAConstants.credentialsTemplate` so the user has something concrete
    /// to edit. The boilerplate uses placeholder strings (`AKIA_KEY_HERE`, etc.) which
    /// `AWSCredentialLogic.hasPlaceholderValues` later refuses to sign in with.
    func editCredentialsFile() {
        let url = MFAConstants.awsCredentialsURL
        let fm = FileManager.default
        let dir = url.deletingLastPathComponent()
        do {
            if !fm.fileExists(atPath: dir.path) {
                try fm.createDirectory(at: dir, withIntermediateDirectories: true, attributes: [
                    // 0700 — only the user can list / traverse the dotfile dir.
                    .posixPermissions: 0o700,
                ])
            }
            if !fm.fileExists(atPath: url.path) {
                let data = Data(MFAConstants.credentialsTemplate.utf8)
                try data.write(to: url, options: [.atomic])
                // 0600 — credentials file is treated like a secret even when seeded
                // with placeholders. Avoid surprising the user later when they paste
                // the real keys in.
                try fm.setAttributes([.posixPermissions: 0o600], ofItemAtPath: url.path)
                AppLogger.info("Created ~/.aws/credentials from template")
                refreshProfiles(clearBanner: false)
            }
        } catch {
            banner = "Could not prepare ~/.aws/credentials: \(error.localizedDescription)"
            AppLogger.warning("editCredentialsFile prep failed: \(String(describing: error))")
            return
        }
        // NSWorkspace.open routes through LaunchServices, which respects the user's
        // default app for this UTI (TextEdit / VS Code / etc.). No `xdg-open` style
        // shell-out, no quoting headaches.
        NSWorkspace.shared.open(url)
    }

    func revealLogsFolder() {
        NSWorkspace.shared.open(MFAConstants.logDirectoryURL())
    }

    /// Open the standard IAM-user sign-in page for this profile's AWS account in the
    /// default browser. The URL pre-fills the account ID; the user authenticates with
    /// their IAM username + password + MFA in the browser, exactly as if they typed
    /// `https://<accountId>.signin.aws.amazon.com/console` themselves.
    ///
    /// The app does NOT touch credentials here: no STS calls, no federation tokens,
    /// no AssumeRole. This is just a deep link to the standard AWS sign-in page,
    /// which keeps the security model identical to the user logging in by hand.
    func openConsole(longTerm: String) {
        let display = ProfileNaming.displayName(longTermProfile: longTerm)
        guard let accountId = resolveAccountId(longTerm: longTerm) else {
            UserNotificationsService.shared.notifyInfo(
                title: "Cannot open AWS Console",
                body: "Account ID unknown for \(display). Sign in once first, or set `mfa_serial` in ~/.aws/config."
            )
            return
        }
        guard let url = URL(string: "https://\(accountId).signin.aws.amazon.com/console") else {
            UserNotificationsService.shared.notifyInfo(
                title: "Cannot open AWS Console",
                body: "Invalid URL for account \(accountId)."
            )
            return
        }
        NSWorkspace.shared.open(url)
        UserNotificationsService.shared.notifyInfo(
            title: "AWS Console",
            body: "Opened sign-in for \(display) (account \(accountId))."
        )
        AppLogger.info("Opened AWS Console sign-in for \(display) (account \(accountId))")
    }

    /// Two sources, in order:
    /// 1. The cached `ProfileMetadata.accountId` populated by `sts:GetCallerIdentity`
    ///    after the first sign-in (most accurate).
    /// 2. The 12-digit account segment of the `mfa_serial` ARN
    ///    (`arn:aws:iam::714967089364:mfa/<user>`) — works even if the profile has
    ///    never signed in, as long as `mfa_serial` is configured.
    private func resolveAccountId(longTerm: String) -> String? {
        if let cached = metadataByLongTerm[longTerm]?.accountId, !cached.isEmpty {
            return cached
        }
        let cred = (try? AWSINIFile.load(url: MFAConstants.awsCredentialsURL)) ?? AWSINIFile()
        let conf = (try? AWSINIFile.load(url: MFAConstants.awsConfigURL)) ?? AWSINIFile()
        guard let serial = AWSCredentialLogic.mfaSerial(
            longTermProfile: longTerm,
            config: conf,
            credentials: cred
        ) else {
            return nil
        }
        return AWSCredentialLogic.accountId(fromMFASerial: serial)
    }

    func setSessionDuration(seconds: Int) {
        let clamped = AppPreferenceStorage.clampSessionDuration(seconds)
        AppPreferenceStorage.saveSessionDurationSeconds(clamped)
        sessionDurationSeconds = clamped
    }

    func setKeyExpirationDays(_ days: Int) {
        awsKeyExpirationDays = AppPreferenceStorage.saveKeyExpirationDays(days)
    }

    func setKeyWarningDays(_ days: Int) {
        let v = max(1, days)
        AppPreferenceStorage.saveKeyWarningDays(v)
        awsKeyWarningDays = v
    }

    func setExtraIAMKeyPolicy(_ policy: ExtraIAMKeyPolicy) {
        AppPreferenceStorage.saveExtraIAMKeyPolicy(policy)
        extraIAMKeyPolicy = policy
    }

    func setNotificationsLeadMinutes(_ minutes: Int) {
        notificationsLeadMinutes = AppPreferenceStorage.saveNotificationsLeadMinutes(minutes)
    }

    /// Fires an immediate banner so the user can verify macOS notification permissions.
    /// If the OS has denied notification authorization, surfaces an alert and offers
    /// to open System Settings → Notifications for this app.
    func sendTestNotification() {
        UserNotificationsService.shared.deliverTest { [weak self] delivered in
            guard let self else { return }
            if !delivered {
                self.banner = "macOS hasn't authorized notifications for AWS MFA Login. Open System Settings → Notifications to allow them."
                self.presentNotificationAuthorizationAlert()
            } else {
                self.banner = "Test notification sent. If you don't see a banner, check Focus / Do Not Disturb and System Settings → Notifications."
            }
        }
    }

    private func presentNotificationAuthorizationAlert() {
        let alert = NSAlert()
        alert.messageText = "Notifications are not allowed"
        alert.informativeText = """
        macOS has not granted AWS MFA Login permission to show notifications. Open \
        System Settings → Notifications, find “AWS MFA Login”, and allow Alerts (or Banners).
        """
        alert.alertStyle = .warning
        alert.addButton(withTitle: "Open System Settings")
        alert.addButton(withTitle: "Cancel")
        NSApp.activate(ignoringOtherApps: true)
        let response = alert.runModal()
        if response == .alertFirstButtonReturn,
           let url = URL(string: "x-apple.systempreferences:com.apple.preference.notifications") {
            NSWorkspace.shared.open(url)
        }
    }

    func syncOpenAtLoginFromService() {
        let enabled = (SMAppService.mainApp.status == .enabled)
        suppressOpenAtLoginApply = true
        openAtLogin = enabled
        suppressOpenAtLoginApply = false
    }

    private func persistOpenAtLogin(_ on: Bool) {
        do {
            if on {
                try SMAppService.mainApp.register()
            } else {
                try SMAppService.mainApp.unregister()
            }
            syncOpenAtLoginFromService()
        } catch {
            banner = "Could not change Login Items: \(error.localizedDescription)"
            syncOpenAtLoginFromService()
        }
    }

    /// On the very first launch on this user account, register the app as a Login Item
    /// so the user gets the menu bar icon back automatically after each reboot. The
    /// `firstRunCompleted` flag is flipped regardless of success so a permission
    /// failure isn't retried on every subsequent launch — the user can always toggle
    /// "Open at Login" manually from Settings.
    private func enableOpenAtLoginIfFirstRun() {
        guard !AppPreferenceStorage.loadFirstRunCompleted() else { return }
        AppPreferenceStorage.saveFirstRunCompleted(true)
        // Skip if already registered (e.g. previous install or external tooling) — we
        // don't want to surface a Login Items prompt the user already approved before.
        guard SMAppService.mainApp.status != .enabled else {
            AppLogger.info("First run: Open at Login already registered, leaving as is")
            return
        }
        do {
            try SMAppService.mainApp.register()
            syncOpenAtLoginFromService()
            AppLogger.info("First run: enabled Open at Login by default")
        } catch {
            // Most common cause: macOS shows the user a Login Items approval prompt and
            // they haven't tapped "Allow" yet — the call returns an error but the system
            // remembers the request. Don't surface a banner; user can retry from Settings.
            AppLogger.warning("First run: could not auto-enable Open at Login: \(error.localizedDescription)")
        }
    }

    private func applyAuthBanner(_ result: AuthFlowResult, longTerm: String? = nil) {
        switch result {
        case let .authenticated(summary):
            banner = summary
            // The MFA dialog closes silently on success, so the only visible
            // feedback would be the menu bar's first-row banner — invisible
            // until the user re-opens the menu. Surface confirmation through
            // the OS notification system so it appears immediately.
            //
            // Note: this path requires `System Settings → Notifications →
            // AWS MFA Login` to allow banners. If the user reports they don't
            // see the toast, the test-notification flow in Settings →
            // Notifications surfaces an authorization alert.
            if let longTerm {
                let display = ProfileNaming.displayName(longTermProfile: longTerm)
                UserNotificationsService.shared.notifyInfo(
                    title: "Signed in to \(display)",
                    body: summary
                )
            }
        case .skippedValid:
            banner = "Already signed in with a valid session."
        case .skippedUser:
            banner = "Skipped."
        case let .failed(msg):
            banner = msg
        }
    }
}

private struct MenuRootView: View {
    @EnvironmentObject private var model: AppModel

    private static let sessionDurationPresets = [3600, 14_400, 28_800, 43_200, 86_400, 129_000]
    private static let keyExpirationPresets = [90, 180, 270, 365]
    private static let keyWarningPresets = [7, 14, 30, 60]
    private static let notificationLeadPresets = [5, 10, 15, 30, 60]

    private func menuCheckTitle(selected: Bool, _ title: String) -> String {
        selected ? "✓ \(title)" : title
    }

    private func sessionDurationMenuTitle(seconds: Int) -> String {
        let hours = seconds / 3600
        let minutes = (seconds % 3600) / 60
        if minutes == 0 {
            return "\(hours) hour\(hours == 1 ? "" : "s")"
        }
        return "\(hours)h \(minutes)m"
    }

    private func expirationPresetTitle(days: Int) -> String {
        "\(days) days"
    }

    private func warningPresetTitle(days: Int) -> String {
        "\(days) days before limit"
    }

    /// Inline legend — avoid `.foregroundStyle` on the whole row so symbol colors survive NSMenu bridging.
    private var legendRow: some View {
        HStack(spacing: 8) {
            legendChip(symbol: "checkmark.circle.fill", color: Color(nsColor: .systemGreen), text: "Active")
            legendChip(symbol: "circle", color: Color(nsColor: .secondaryLabelColor), text: "Not signed in")
            legendChip(symbol: "exclamationmark.circle.fill", color: Color(nsColor: .systemOrange), text: "Expired")
        }
        .font(.caption2)
        .imageScale(.small)
    }

    /// Two distinct `Menu` views per profile state — prevents SwiftUI/`NSMenu` from reusing stale submenu items (e.g. "Force new session" after expiry).
    @ViewBuilder
    private func profileMenu(for row: ProfileRow) -> some View {
        if row.sessionValid {
            Menu {
                metadataHeader(for: row)
                Text(row.statusLabel)
                    .font(.caption.weight(.medium))
                    .foregroundStyle(Color(nsColor: .labelColor))
                Divider()
                Button("Force new session…") {
                    model.signIn(longTerm: row.longTermName, force: true)
                }
                .disabled(model.isWorking)
                Button("Close session…") {
                    model.closeSession(longTerm: row.longTermName)
                }
                .disabled(model.isWorking)
                Divider()
                Button("Open AWS Console…") {
                    model.openConsole(longTerm: row.longTermName)
                }
                .disabled(model.isWorking)
            } label: {
                profileMenuLabel(for: row)
            }
            .id("\(row.longTermName)#valid#\(row.id)")
        } else {
            Menu {
                metadataHeader(for: row)
                Text(row.statusLabel)
                    .font(.caption.weight(.medium))
                    .foregroundStyle(Color(nsColor: .labelColor))
                Divider()
                Button("Sign in") {
                    model.signIn(longTerm: row.longTermName, force: false)
                }
                .disabled(model.isWorking)
            } label: {
                profileMenuLabel(for: row)
            }
            .id("\(row.longTermName)#inactive#\(row.id)")
        }
    }

    /// Identity + key-age summary at the top of a profile submenu. Each line is a separate `Text`
    /// so `NSMenu` renders them as individual disabled rows — matching the layout in the request.
    @ViewBuilder
    private func metadataHeader(for row: ProfileRow) -> some View {
        if let meta = model.metadataByLongTerm[row.longTermName] {
            let user = meta.userName?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
            let account = meta.accountId?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
            let hasIdentity = !user.isEmpty || !account.isEmpty

            if !user.isEmpty {
                Text("ℹ User: \(user)")
                    .font(MenuRootView.metadataFont)
                    .foregroundStyle(Color(nsColor: .labelColor))
            }
            if !account.isEmpty {
                Text("Account: \(account)")
                    .font(MenuRootView.metadataFont)
                    .foregroundStyle(Color(nsColor: .labelColor))
            }
            if let age = meta.keyAgeDays {
                let limit = model.awsKeyExpirationDays
                let warn = model.awsKeyWarningDays
                let exceeded = age >= limit
                let approaching = !exceeded && (limit - age) <= warn
                let symbol = (exceeded || approaching) ? "⚠" : "ℹ"
                Text("\(symbol) Access key age: \(age) day\(age == 1 ? "" : "s")")
                    .font(MenuRootView.metadataFont)
                    .foregroundStyle(Color(nsColor: .labelColor))
                if exceeded {
                    Text("ROTATION REQUIRED")
                        .font(MenuRootView.metadataFontBold)
                        .foregroundStyle(Color(nsColor: .systemOrange))
                    Text("(exceeded \(limit) days)")
                        .font(MenuRootView.metadataFont)
                        .foregroundStyle(Color(nsColor: .systemOrange))
                } else if approaching {
                    Text("Rotation recommended")
                        .font(MenuRootView.metadataFontBold)
                        .foregroundStyle(Color(nsColor: .secondaryLabelColor))
                    Text("(\(max(0, limit - age)) day\((limit - age) == 1 ? "" : "s") left)")
                        .font(MenuRootView.metadataFont)
                        .foregroundStyle(Color(nsColor: .secondaryLabelColor))
                }
            }
            if hasIdentity || meta.keyAgeDays != nil {
                Divider()
            }
        }
    }

    /// Larger than `.caption` so the identity / key-age rows stay readable; bridged into NSMenu via SwiftUI hosting.
    fileprivate static let metadataFont: Font = .system(size: 13, weight: .medium)
    fileprivate static let metadataFontBold: Font = .system(size: 13, weight: .bold)

    private func profileMenuLabel(for row: ProfileRow) -> some View {
        Text("\(row.menuStatusIndicator)  \(row.displayName)")
            .fontWeight(row.sessionValid ? .semibold : .regular)
    }

    private func legendChip(symbol: String, color: Color, text: String) -> some View {
        HStack(spacing: 4) {
            Image(systemName: symbol)
                .font(.caption2.weight(.semibold))
                .symbolRenderingMode(.palette)
                .foregroundStyle(color, color)
            Text(text)
                .foregroundStyle(.secondary)
        }
    }

    var body: some View {
        Group {
            if model.credentialsFileMissing {
                Text("No ~/.aws/credentials file exists.")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .multilineTextAlignment(.leading)
                    .fixedSize(horizontal: false, vertical: true)
                    .padding(.horizontal, 12)
                    .padding(.top, 8)
                    .padding(.bottom, 4)

                Button("How to set up ~/.aws…") {
                    ConfigurationHelpPanelController.shared.show()
                }

                Divider()
            } else if let banner = model.banner {
                Text(banner)
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .multilineTextAlignment(.leading)
                    .fixedSize(horizontal: false, vertical: true)
                    .padding(.horizontal, 12)
                    .padding(.vertical, 8)
            }

            if model.profiles.isEmpty {
                if model.banner == nil, !model.credentialsFileMissing {
                    Text("No eligible profiles.")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                        .padding(.horizontal, 12)
                }
            } else {
                let signedIn = model.profiles.filter(\.sessionValid).count
                let total = model.profiles.count

                Section {
                    ForEach(model.profiles) { row in
                        profileMenu(for: row)
                    }
                } header: {
                    VStack(alignment: .leading, spacing: 2) {
                        HStack(alignment: .firstTextBaseline, spacing: 6) {
                            Text("Profiles")
                                .font(.caption.weight(.semibold))
                                .foregroundStyle(.secondary)
                            Text("·")
                                .font(.caption2)
                                .foregroundStyle(.tertiary)
                            Text("\(signedIn) of \(total) signed in")
                                .font(.caption2)
                                .foregroundStyle(.tertiary)
                        }
                        legendRow
                    }
                    .textCase(nil)
                }
            }

            Divider()

            Button("Sign in to all profiles…") {
                model.signInAll()
            }
            .disabled(model.isWorking || model.profiles.isEmpty)

            Button("Profile Editor…") {
                model.showProfileEditor()
            }
            .disabled(model.isWorking)

            Divider()

            Menu {
                Toggle("Open at Login", isOn: $model.openAtLogin)

                Divider()

                Menu("MFA session duration") {
                    ForEach(Self.sessionDurationPresets, id: \.self) { seconds in
                        Button {
                            model.setSessionDuration(seconds: seconds)
                        } label: {
                            Text(menuCheckTitle(selected: model.sessionDurationSeconds == seconds, sessionDurationMenuTitle(seconds: seconds)))
                        }
                    }
                }

                Menu("Access key max age") {
                    ForEach(Self.keyExpirationPresets, id: \.self) { days in
                        Button {
                            model.setKeyExpirationDays(days)
                        } label: {
                            Text(menuCheckTitle(selected: model.awsKeyExpirationDays == days, expirationPresetTitle(days: days)))
                        }
                    }
                }

                Menu("Rotation warning window") {
                    ForEach(Self.keyWarningPresets, id: \.self) { days in
                        Button {
                            model.setKeyWarningDays(days)
                        } label: {
                            Text(menuCheckTitle(selected: model.awsKeyWarningDays == days, warningPresetTitle(days: days)))
                        }
                    }
                }

                Menu("Extra IAM keys") {
                    ForEach(ExtraIAMKeyPolicy.allCases, id: \.self) { policy in
                        Button {
                            model.setExtraIAMKeyPolicy(policy)
                        } label: {
                            Text(menuCheckTitle(selected: model.extraIAMKeyPolicy == policy, policy.menuTitle))
                        }
                    }
                }

                Divider()

                Menu("Notifications") {
                    Toggle("Enable expiry banners", isOn: $model.notificationsEnabled)

                    Menu("Notify before expiration") {
                        ForEach(Self.notificationLeadPresets, id: \.self) { minutes in
                            Button {
                                model.setNotificationsLeadMinutes(minutes)
                            } label: {
                                Text(menuCheckTitle(
                                    selected: model.notificationsLeadMinutes == minutes,
                                    "\(minutes) minute\(minutes == 1 ? "" : "s")"
                                ))
                            }
                        }
                    }
                    .disabled(!model.notificationsEnabled)

                    Divider()

                    Toggle("Auto sign-in when session expires", isOn: $model.autoSignInOnExpire)

                    Divider()

                    Button("Send test notification") {
                        model.sendTestNotification()
                    }
                    .disabled(!model.notificationsEnabled)
                }

                Divider()

                Button("Edit credentials file") {
                    model.editCredentialsFile()
                }

                Button("Open logs folder") {
                    model.revealLogsFolder()
                }

                Divider()

                Menu("About") {
                    Text(AppVersion.aboutLabel)
                        .font(.caption.weight(.medium))
                        .foregroundStyle(Color(nsColor: .labelColor))
                    Button("Copy version info") {
                        let pb = NSPasteboard.general
                        pb.clearContents()
                        pb.setString(AppVersion.aboutLabel, forType: .string)
                    }
                }
            } label: {
                Label("Settings", systemImage: "gearshape")
            }

            Divider()

            Button("Show Window") {
                model.showMainWindow()
            }

            Button("Quit") {
                NSApplication.shared.terminate(nil)
            }
            .keyboardShortcut("q", modifiers: [.command])
        }
        .onAppear {
            model.refreshProfiles(clearBanner: false)
            model.syncOpenAtLoginFromService()
        }
    }
}
