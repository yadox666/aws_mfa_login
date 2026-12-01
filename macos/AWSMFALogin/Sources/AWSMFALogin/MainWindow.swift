import AppKit
import SwiftUI

// SECURITY NOTES:
// - This window only displays profile names, IAM user names, account IDs, key age,
//   and session time remaining. It does not show secret keys, session tokens, or MFA codes.
// - Sign-in, credential editing, and console links go through the existing AppModel paths.
// - Account IDs and user names are selectable so they can be copied; secret material is not.

/// Why the main window is being presented.
enum MainWindowPresentation {
    /// The user opened the app, chose Show Window, or clicked the app again.
    case userInvoked
    /// A cold start that was not a login item. Leave an already-open setup panel in front.
    case automaticLaunch
}

/// Coalesces launch/reopen requests so the window is presented once `AppModel` exists.
enum MainWindowRequest {
    static var pending: MainWindowPresentation?

    static func request(_ presentation: MainWindowPresentation) {
        // An explicit user request wins over a passive launch that is still queued.
        if pending != .userInvoked {
            pending = presentation
        }
        DispatchQueue.main.async {
            NotificationCenter.default.post(name: .awsMFAShowMainWindow, object: nil)
        }
    }
}

extension Notification.Name {
    /// Ask `AppModel` to present the main window. The presentation style is `MainWindowRequest.pending`.
    static let awsMFAShowMainWindow = Notification.Name("AWSMFALogin.showMainWindow")
}

/// Normal (non-floating) window with the same actions as the menu bar menu.
///
/// The menu bar icon can be pushed off-screen when the menu bar is full. This window
/// is the other way in: opening the app from Finder, Spotlight, or Launchpad shows it.
/// Closing it leaves the menu bar app running.
@MainActor
final class MainWindowController {
    private var window: NSWindow?
    private var closeDelegate: MainWindowCloseDelegate?

    /// The live window, if one is on screen. Used so a launch doesn't treat this window as "something else".
    var visibleWindow: NSWindow? {
        guard let window, window.isVisible else { return nil }
        return window
    }

    func show(model: AppModel, makeKey: Bool) {
        let panel: NSWindow
        let isFirstPresentation: Bool
        if let window {
            panel = window
            isFirstPresentation = false
        } else {
            panel = makeWindow(model: model)
            window = panel
            isFirstPresentation = true
        }

        let previousKey = NSApp.keyWindow
        NSApp.activate(ignoringOtherApps: true)
        if makeKey || previousKey == nil || previousKey === panel {
            panel.makeKeyAndOrderFront(nil)
            panel.orderFrontRegardless()
        } else {
            panel.orderFront(nil)
            previousKey?.makeKeyAndOrderFront(nil)
        }
        if isFirstPresentation {
            centerOnActiveScreen(panel)
        }
    }

    private func makeWindow(model: AppModel) -> NSWindow {
        let root = MainWindowView { [weak self] in
            self?.window?.performClose(nil)
        }
            .environmentObject(model)
        let host = NSHostingController(rootView: root)
        host.sizingOptions = .minSize

        let panel = NSWindow(
            contentRect: NSRect(x: 0, y: 0, width: 560, height: 640),
            styleMask: [.titled, .closable, .miniaturizable, .resizable],
            backing: .buffered,
            defer: false
        )
        panel.title = "AWS MFA Login"
        panel.identifier = NSUserInterfaceItemIdentifier("AWSMFALoginMainWindow")
        panel.contentViewController = host
        panel.minSize = NSSize(width: 480, height: 420)
        panel.isReleasedWhenClosed = false
        panel.hidesOnDeactivate = false
        panel.tabbingMode = .disallowed
        // Come to the space the user is on, so opening the app still shows the window
        // from a full-screen app or another desktop.
        panel.collectionBehavior.insert(.moveToActiveSpace)
        panel.backgroundColor = .windowBackgroundColor

        let delegate = MainWindowCloseDelegate { [weak self] in
            self?.window?.delegate = nil
            self?.window = nil
            self?.closeDelegate = nil
        }
        closeDelegate = delegate
        panel.delegate = delegate
        return panel
    }

    /// Center after ordering the window onscreen, when AppKit has assigned it to
    /// the active display and SwiftUI has established its final initial size.
    private func centerOnActiveScreen(_ panel: NSWindow) {
        let screen = panel.screen ?? NSScreen.main ?? NSScreen.screens.first
        guard let visibleFrame = screen?.visibleFrame else {
            panel.center()
            return
        }
        let origin = NSPoint(
            x: visibleFrame.midX - panel.frame.width / 2,
            y: visibleFrame.midY - panel.frame.height / 2
        )
        panel.setFrameOrigin(origin)
    }
}

private final class MainWindowCloseDelegate: NSObject, NSWindowDelegate {
    private let onClose: () -> Void
    init(onClose: @escaping () -> Void) { self.onClose = onClose }
    func windowWillClose(_ notification: Notification) { onClose() }
}

// MARK: - Window contents

private struct MainWindowView: View {
    @EnvironmentObject private var model: AppModel
    @State private var showingSettings = false
    let onClose: () -> Void

    var body: some View {
        VStack(spacing: 0) {
            header
            if let banner = model.banner, !banner.isEmpty {
                Text(banner)
                    .font(.callout)
                    .foregroundStyle(.secondary)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .textSelection(.enabled)
                    .padding(10)
                    .background(
                        Color(nsColor: .controlBackgroundColor),
                        in: RoundedRectangle(cornerRadius: 8, style: .continuous)
                    )
                    .padding(.horizontal, 16)
                    .padding(.bottom, 8)
            }
            Divider()
            content
            Divider()
            footer
        }
        .frame(minWidth: 480, minHeight: 420)
        .frame(maxWidth: .infinity, maxHeight: .infinity)
        .background(Color(nsColor: .windowBackgroundColor))
        .onAppear {
            model.refreshProfiles(clearBanner: false, refreshMetadata: true)
            model.syncOpenAtLoginFromService()
        }
        .sheet(isPresented: $showingSettings) {
            MainWindowSettingsView()
                .environmentObject(model)
        }
    }

    private var signedInSummary: String {
        if model.credentialsFileMissing {
            return "Credentials file missing"
        }
        if model.profiles.isEmpty {
            return "No profiles"
        }
        let signedIn = model.profiles.filter(\.sessionValid).count
        return "\(signedIn) of \(model.profiles.count) signed in"
    }

    private var header: some View {
        HStack(alignment: .firstTextBaseline, spacing: 12) {
            VStack(alignment: .leading, spacing: 6) {
                Text(signedInSummary)
                    .font(.title3.weight(.semibold))
                if !model.profiles.isEmpty {
                    legend
                }
            }
            Spacer(minLength: 8)
            if model.isWorking {
                HStack(spacing: 8) {
                    ProgressView()
                        .controlSize(.small)
                    Text("Signing in…")
                        .font(.callout)
                        .foregroundStyle(.secondary)
                }
            }
        }
        .padding(.horizontal, 16)
        .padding(.vertical, 14)
    }

    private var legend: some View {
        HStack(spacing: 12) {
            legendChip(symbol: "checkmark.circle.fill", color: Color(nsColor: .systemGreen), text: "Active")
            legendChip(symbol: "circle", color: Color(nsColor: .secondaryLabelColor), text: "Not signed in")
            legendChip(symbol: "exclamationmark.circle.fill", color: Color(nsColor: .systemOrange), text: "Expired")
        }
        .font(.caption)
    }

    private func legendChip(symbol: String, color: Color, text: String) -> some View {
        HStack(spacing: 4) {
            Image(systemName: symbol)
                .symbolRenderingMode(.palette)
                .foregroundStyle(color, color)
            Text(text)
                .foregroundStyle(.secondary)
        }
    }

    @ViewBuilder
    private var content: some View {
        if model.credentialsFileMissing {
            ContentUnavailableView {
                Label("No credentials file", systemImage: "doc.badge.plus")
            } description: {
                Text("No ~/.aws/credentials file exists.")
            } actions: {
                Button("How to set up ~/.aws…") {
                    ConfigurationHelpPanelController.shared.show()
                }
                Button("Profile Editor…") {
                    model.showProfileEditor()
                }
                .disabled(model.isWorking)
            }
            .frame(maxWidth: .infinity, maxHeight: .infinity)
        } else if model.profiles.isEmpty {
            ContentUnavailableView {
                Label("No eligible profiles", systemImage: "person.crop.circle.badge.plus")
            } description: {
                Text("No eligible profiles.")
            } actions: {
                Button("Profile Editor…") {
                    model.showProfileEditor()
                }
                .disabled(model.isWorking)
                Button("How to set up ~/.aws…") {
                    ConfigurationHelpPanelController.shared.show()
                }
            }
            .frame(maxWidth: .infinity, maxHeight: .infinity)
        } else {
            ScrollView {
                LazyVStack(spacing: 10) {
                    ForEach(model.profiles) { row in
                        ProfileWindowCard(row: row)
                    }
                }
                .padding(16)
            }
            .frame(maxWidth: .infinity, maxHeight: .infinity)
        }
    }

    private var footer: some View {
        HStack(spacing: 8) {
            Button("Sign in to all profiles…") {
                model.signInAll()
            }
            .buttonStyle(.borderedProminent)
            .disabled(model.isWorking || model.profiles.isEmpty)

            Button("Profile Editor…") {
                model.showProfileEditor()
            }
            .disabled(model.isWorking)

            Spacer(minLength: 8)

            Button("Settings…") {
                showingSettings = true
            }
            .disabled(model.isWorking)

            Button("Close") {
                onClose()
            }
            .keyboardShortcut(.cancelAction)
        }
        .padding(12)
    }
}

private struct ProfileWindowCard: View {
    @EnvironmentObject private var model: AppModel
    let row: ProfileRow

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack(alignment: .top, spacing: 10) {
                Image(systemName: row.statusSymbolName)
                    .font(.title3)
                    .symbolRenderingMode(.palette)
                    .foregroundStyle(row.statusSymbolColor, row.statusSymbolColor)
                    .frame(width: 22, alignment: .center)
                    .accessibilityLabel(row.statusLabel)
                VStack(alignment: .leading, spacing: 3) {
                    Text(row.displayName)
                        .font(.body.weight(.semibold))
                        .lineLimit(1)
                        .truncationMode(.middle)
                    Text(row.statusLabel)
                        .font(.callout)
                        .foregroundStyle(.secondary)
                    metadata
                }
                Spacer(minLength: 0)
            }

            HStack(spacing: 8) {
                if row.sessionValid {
                    Button("Force new session…") {
                        model.signIn(longTerm: row.longTermName, force: true)
                    }
                    Button("Open AWS Console…") {
                        model.openConsole(longTerm: row.longTermName)
                    }
                } else {
                    Button("Sign in") {
                        model.signIn(longTerm: row.longTermName, force: false)
                    }
                    .buttonStyle(.borderedProminent)
                }
                Spacer(minLength: 0)
            }
            .controlSize(.small)
            .disabled(model.isWorking)
        }
        .padding(12)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(
            Color(nsColor: .controlBackgroundColor),
            in: RoundedRectangle(cornerRadius: 10, style: .continuous)
        )
        .accessibilityElement(children: .contain)
    }

    @ViewBuilder
    private var metadata: some View {
        if let meta = model.metadataByLongTerm[row.longTermName] {
            let user = meta.userName?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
            let account = meta.accountId?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
            if !user.isEmpty {
                Text("User: \(user)")
                    .font(.callout)
                    .foregroundStyle(.secondary)
                    .textSelection(.enabled)
            }
            if !account.isEmpty {
                Text("Account: \(account)")
                    .font(.callout.monospacedDigit())
                    .foregroundStyle(.secondary)
                    .textSelection(.enabled)
            }
            if let age = meta.keyAgeDays {
                keyAge(age)
            }
        }
    }

    @ViewBuilder
    private func keyAge(_ age: Int) -> some View {
        let limit = model.awsKeyExpirationDays
        let warn = model.awsKeyWarningDays
        let exceeded = age >= limit
        let approaching = !exceeded && (limit - age) <= warn
        Text("Access key age: \(age) day\(age == 1 ? "" : "s")")
            .font(.callout)
            .foregroundStyle(.secondary)
        if exceeded {
            Text("Rotation required · exceeded \(limit) days")
                .font(.callout.weight(.semibold))
                .foregroundStyle(Color(nsColor: .systemOrange))
        } else if approaching {
            let left = max(0, limit - age)
            Text("Rotation recommended · \(left) day\(left == 1 ? "" : "s") left")
                .font(.callout.weight(.medium))
                .foregroundStyle(.secondary)
        }
    }
}

// MARK: - Settings

private struct MainWindowSettingsView: View {
    @EnvironmentObject private var model: AppModel
    @Environment(\.dismiss) private var dismiss

    private static let sessionDurationPresets = [3600, 14_400, 28_800, 43_200, 86_400, 129_000]
    private static let keyExpirationPresets = [90, 180, 270, 365]
    private static let keyWarningPresets = [7, 14, 30, 60]
    private static let notificationLeadPresets = [5, 10, 15, 30, 60]

    var body: some View {
        VStack(spacing: 0) {
            HStack {
                Text("Settings")
                    .font(.title3.weight(.semibold))
                Spacer()
                Button("Done") { dismiss() }
                    .keyboardShortcut(.defaultAction)
            }
            .padding(.horizontal, 16)
            .padding(.vertical, 12)
            Divider()
            ScrollView {
            Form {
                Section("General") {
                    Toggle("Open at Login", isOn: $model.openAtLogin)
                    Picker("MFA session duration", selection: durationSelection) {
                        ForEach(choices(Self.sessionDurationPresets, current: model.sessionDurationSeconds), id: \.self) { seconds in
                            Text(sessionDurationTitle(seconds: seconds)).tag(seconds)
                        }
                    }
                }

                Section("Access keys") {
                    Picker("Access key max age", selection: keyExpirationSelection) {
                        ForEach(choices(Self.keyExpirationPresets, current: model.awsKeyExpirationDays), id: \.self) { days in
                            Text("\(days) days").tag(days)
                        }
                    }
                    Picker("Rotation warning window", selection: keyWarningSelection) {
                        ForEach(choices(Self.keyWarningPresets, current: model.awsKeyWarningDays), id: \.self) { days in
                            Text("\(days) days before limit").tag(days)
                        }
                    }
                    Picker("Extra IAM keys", selection: extraKeySelection) {
                        ForEach(ExtraIAMKeyPolicy.allCases, id: \.self) { policy in
                            Text(policy.menuTitle).tag(policy)
                        }
                    }
                }

                Section("Notifications") {
                    Toggle("Enable expiry banners", isOn: $model.notificationsEnabled)
                    Picker("Notify before expiration", selection: leadSelection) {
                        ForEach(choices(Self.notificationLeadPresets, current: model.notificationsLeadMinutes), id: \.self) { minutes in
                            Text("\(minutes) minute\(minutes == 1 ? "" : "s")").tag(minutes)
                        }
                    }
                    .disabled(!model.notificationsEnabled)
                    Toggle("Auto sign-in when session expires", isOn: $model.autoSignInOnExpire)
                    Button("Send test notification") {
                        model.sendTestNotification()
                    }
                    .disabled(!model.notificationsEnabled)
                }

                Section("Files") {
                    Button("Edit credentials file") {
                        model.editCredentialsFile()
                    }
                    Button("How to set up ~/.aws…") {
                        ConfigurationHelpPanelController.shared.show()
                    }
                    Button("Open logs folder") {
                        model.revealLogsFolder()
                    }
                }

                Section("About") {
                    LabeledContent("Version") {
                        Text(AppVersion.aboutLabel)
                            .foregroundStyle(.secondary)
                            .textSelection(.enabled)
                    }
                    Button("Copy version info") {
                        let pasteboard = NSPasteboard.general
                        pasteboard.clearContents()
                        pasteboard.setString(AppVersion.aboutLabel, forType: .string)
                    }
                }
            }
            .formStyle(.grouped)
            }
        }
        .frame(width: 500, height: 620)
        .background(Color(nsColor: .windowBackgroundColor))
    }

    private var durationSelection: Binding<Int> {
        Binding(
            get: { model.sessionDurationSeconds },
            set: { model.setSessionDuration(seconds: $0) }
        )
    }

    private var keyExpirationSelection: Binding<Int> {
        Binding(
            get: { model.awsKeyExpirationDays },
            set: { model.setKeyExpirationDays($0) }
        )
    }

    private var keyWarningSelection: Binding<Int> {
        Binding(
            get: { model.awsKeyWarningDays },
            set: { model.setKeyWarningDays($0) }
        )
    }

    private var extraKeySelection: Binding<ExtraIAMKeyPolicy> {
        Binding(
            get: { model.extraIAMKeyPolicy },
            set: { model.setExtraIAMKeyPolicy($0) }
        )
    }

    private var leadSelection: Binding<Int> {
        Binding(
            get: { model.notificationsLeadMinutes },
            set: { model.setNotificationsLeadMinutes($0) }
        )
    }

    private func choices(_ presets: [Int], current: Int) -> [Int] {
        guard !presets.contains(current) else { return presets }
        return (presets + [current]).sorted()
    }

    private func sessionDurationTitle(seconds: Int) -> String {
        let hours = seconds / 3600
        let minutes = (seconds % 3600) / 60
        if minutes == 0 {
            return "\(hours) hour\(hours == 1 ? "" : "s")"
        }
        return "\(hours)h \(minutes)m"
    }
}
