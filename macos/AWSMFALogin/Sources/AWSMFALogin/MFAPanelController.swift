import AppKit
import SwiftUI

private final class ResumeOnceMFA {
    private var continuation: CheckedContinuation<MFAOutcome, Never>?
    init(_ c: CheckedContinuation<MFAOutcome, Never>) {
        continuation = c
    }

    func resume(_ outcome: MFAOutcome) {
        guard let c = continuation else { return }
        continuation = nil
        c.resume(returning: outcome)
    }
}

private final class ResumeOnceOptionalString {
    private var continuation: CheckedContinuation<String?, Never>?
    init(_ c: CheckedContinuation<String?, Never>) {
        continuation = c
    }

    func resume(_ value: String?) {
        guard let c = continuation else { return }
        continuation = nil
        c.resume(returning: value)
    }
}

@MainActor
final class MFAPanelController {
    private var window: NSWindow?
    /// Retained because `NSWindow.delegate` is weak.
    private var windowCloseDelegate: WindowCloseDelegate?

    func promptForMFACode(
        profileDisplay: String,
        accountId: String?,
        attempt: Int,
        maxAttempts: Int,
        allowSkip: Bool,
        durationSeconds: Int
    ) async -> MFAOutcome {
        await withCheckedContinuation { continuation in
            let once = ResumeOnceMFA(continuation)
            NSApp.activate(ignoringOtherApps: true)
            let hours = durationSeconds / 3600
            let minutes = (durationSeconds % 3600) / 60
            // Authenticator apps usually show only the AWS account number, so include
            // it in the hint to help users find the right TOTP entry quickly.
            let accountHint = accountId.map { " (account \($0))" } ?? ""
            let hint =
                allowSkip
                ? "Open your authenticator app for account \"\(profileDisplay)\"\(accountHint). You can skip this profile when signing in to several accounts.\n\nSession length: \(hours)h \(minutes)m."
                : "Open your authenticator app for account \"\(profileDisplay)\"\(accountHint).\n\nSession length: \(hours)h \(minutes)m."

            let root = MFACodePanelView(
                profileDisplay: profileDisplay,
                accountId: accountId,
                attemptText: attempt > 1 ? "Attempt \(attempt) of \(maxAttempts)" : nil,
                footerHint: hint,
                allowSkip: allowSkip,
                onSubmit: { [weak self] code in
                    once.resume(.submitted(code))
                    self?.closeWindow()
                },
                onSkip: { [weak self] in
                    once.resume(.skipped)
                    self?.closeWindow()
                },
                onCancel: { [weak self] in
                    once.resume(.cancelled)
                    self?.closeWindow()
                }
            )
            presentHosting(root) {
                once.resume(.cancelled)
            }
        }
    }

    /// Opens a manual ARN entry panel. Pass a non-empty `hint` when the auto-discovery
    /// path failed (typically `IAM:ListMFADevices` denied) so the user knows why we're
    /// asking and what the workaround is.
    func promptForMFARN(profileDisplay: String, hint: String? = nil) async -> String? {
        await withCheckedContinuation { continuation in
            let once = ResumeOnceOptionalString(continuation)
            NSApp.activate(ignoringOtherApps: true)
            let root = MFAARNPanelView(
                profileDisplay: profileDisplay,
                hint: hint,
                onSubmit: { [weak self] arn in
                    once.resume(arn)
                    self?.closeWindow()
                },
                onCancel: { [weak self] in
                    once.resume(nil)
                    self?.closeWindow()
                }
            )
            presentHosting(root) {
                once.resume(nil)
            }
        }
    }

    /// Pick one of multiple auto-discovered MFA devices for `profileDisplay`. Returns
    /// `nil` if the user cancels (caller should treat that as "abort sign-in").
    func promptForMFADeviceChoice(profileDisplay: String, devices: [String]) async -> String? {
        await withCheckedContinuation { continuation in
            let once = ResumeOnceOptionalString(continuation)
            NSApp.activate(ignoringOtherApps: true)
            let root = MFADevicePickerPanelView(
                profileDisplay: profileDisplay,
                devices: devices,
                onSelect: { [weak self] serial in
                    once.resume(serial)
                    self?.closeWindow()
                },
                onCancel: { [weak self] in
                    once.resume(nil)
                    self?.closeWindow()
                }
            )
            presentHosting(root) {
                once.resume(nil)
            }
        }
    }

    /// Brings the active MFA / ARN / picker panel back to the front when the
    /// user clicks the menu bar icon and finds the dialog buried under other
    /// windows. No-op if no panel is currently presented. Always called from
    /// the main actor (it's wired to `NSApplication.didBecomeActiveNotification`).
    func bringToFront() {
        guard let panel = window else { return }
        NSApp.activate(ignoringOtherApps: true)
        panel.orderFrontRegardless()
        panel.makeKeyAndOrderFront(nil)
    }

    private func presentHosting<V: View>(_ view: V, onForceClose: @escaping () -> Void) {
        closeWindow()
        let host = NSHostingController(rootView: view)
        host.view.frame = CGRect(x: 0, y: 0, width: 400, height: 320)

        let panel = NSWindow(
            contentRect: NSRect(x: 0, y: 0, width: 400, height: 320),
            styleMask: [.titled, .closable, .fullSizeContentView],
            backing: .buffered,
            defer: false
        )
        panel.title = ""
        panel.titleVisibility = .hidden
        panel.titlebarAppearsTransparent = true
        panel.isMovableByWindowBackground = true
        panel.standardWindowButton(.zoomButton)?.isHidden = true
        panel.standardWindowButton(.miniaturizeButton)?.isHidden = true
        panel.contentViewController = host
        panel.center()
        panel.isReleasedWhenClosed = false
        // Stay above other normal windows so the user never has to dig the
        // dialog out from behind their browser / IDE / Slack. Combined with
        // `.canJoinAllSpaces`, the panel also follows the user across Spaces
        // / full-screen contexts (a menu-bar agent has no Dock tile to click,
        // so this is the only path back to the dialog).
        panel.level = .floating
        panel.collectionBehavior.insert(.canJoinAllSpaces)
        panel.collectionBehavior.insert(.fullScreenAuxiliary)
        let del = WindowCloseDelegate(
            onClose: { [weak self] in
                guard let self else {
                    onForceClose()
                    return
                }
                self.window = nil
                self.windowCloseDelegate = nil
                onForceClose()
            }
        )
        windowCloseDelegate = del
        panel.delegate = del

        window = panel
        NSApp.activate(ignoringOtherApps: true)
        panel.makeKeyAndOrderFront(nil)
        panel.orderFrontRegardless()
        // Ensure the SwiftUI host has firstResponder so `@FocusState` resolves on first paint.
        DispatchQueue.main.async { [weak panel, weak host] in
            guard let panel, let host else { return }
            panel.makeFirstResponder(host.view)
        }
    }

    private func closeWindow() {
        window?.delegate = nil
        windowCloseDelegate = nil
        window?.close()
        window = nil
    }
}

private final class WindowCloseDelegate: NSObject, NSWindowDelegate {
    private let onClose: () -> Void
    init(onClose: @escaping () -> Void) {
        self.onClose = onClose
    }

    func windowWillClose(_ notification: Notification) {
        onClose()
    }
}

enum MFAOutcome {
    case submitted(String)
    case skipped
    case cancelled
}

private struct MFACodePanelView: View {
    let profileDisplay: String
    let accountId: String?
    let attemptText: String?
    let footerHint: String
    let allowSkip: Bool
    let onSubmit: (String) -> Void
    let onSkip: () -> Void
    let onCancel: () -> Void

    /// Underlying digits only ("123456"). The text field shows a formatted "XXX YYY" mask via `displayedCode`.
    @State private var code = ""
    @FocusState private var fieldFocused: Bool

    /// Two-way binding that visually splits digits as "XXX YYY" while keeping `code` as raw digits.
    private var displayedCode: Binding<String> {
        Binding(
            get: {
                let digits = code
                guard digits.count > 3 else { return digits }
                let split = digits.index(digits.startIndex, offsetBy: 3)
                return String(digits[..<split]) + " " + String(digits[split...])
            },
            set: { newValue in
                code = String(newValue.filter(\.isNumber).prefix(MFAConstants.mfaTokenLength))
            }
        )
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 20) {
            HStack(alignment: .top, spacing: 14) {
                Image(systemName: "lock.shield.fill")
                    .symbolRenderingMode(.hierarchical)
                    .font(.system(size: 28))
                    .foregroundStyle(.secondary)
                VStack(alignment: .leading, spacing: 6) {
                    Text("Multi-factor authentication")
                        .font(.title3.weight(.semibold))
                    Text("Profile")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                    Text(profileDisplay)
                        .font(.system(.title, design: .rounded).weight(.bold))
                        .foregroundStyle(.primary)
                        .lineLimit(1)
                        .truncationMode(.tail)
                    if let accountId {
                        // Authenticator apps often label entries with only the AWS
                        // account number — surface it next to the profile name so the
                        // user can find the right TOTP entry at a glance.
                        Text("Account \(accountId)")
                            .font(.system(.callout, design: .monospaced).weight(.medium))
                            .foregroundStyle(.secondary)
                            .textSelection(.enabled)
                    }
                    if let attemptText {
                        Text(attemptText)
                            .font(.footnote.weight(.medium))
                            .foregroundStyle(.orange)
                    }
                }
            }

            TextField("123 456", text: displayedCode)
                .textFieldStyle(.roundedBorder)
                .font(.system(size: 28, weight: .semibold, design: .rounded))
                .tracking(6)
                .multilineTextAlignment(.center)
                .focused($fieldFocused)
                .onSubmit { submitIfPossible() }

            Text(footerHint)
                .font(.callout)
                .foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true)

            HStack {
                Button("Cancel") { onCancel() }
                    .keyboardShortcut(.cancelAction)
                Spacer()
                if allowSkip {
                    Button("Skip") { onSkip() }
                        .keyboardShortcut("s", modifiers: [.command])
                }
                Button("Continue") { submitIfPossible() }
                    .keyboardShortcut(.defaultAction)
                    .buttonStyle(.borderedProminent)
                    .disabled(code.count != MFAConstants.mfaTokenLength)
            }
        }
        .padding(24)
        .frame(minWidth: 360)
        .background(Color(nsColor: .windowBackgroundColor))
        .onAppear {
            // Two-pass focus so it survives both initial mount and the moment the NSWindow becomes key.
            fieldFocused = true
            DispatchQueue.main.asyncAfter(deadline: .now() + 0.05) {
                fieldFocused = true
            }
        }
    }

    private func submitIfPossible() {
        guard code.count == MFAConstants.mfaTokenLength else { return }
        onSubmit(code)
    }
}

private struct MFAARNPanelView: View {
    let profileDisplay: String
    let hint: String?
    let onSubmit: (String) -> Void
    let onCancel: () -> Void

    @State private var arn = ""
    @FocusState private var arnFocused: Bool

    private var bodyText: String {
        // When auto-discovery failed (typically AccessDenied on iam:ListMFADevices) the
        // orchestrator passes a context-specific hint; otherwise we use the generic
        // "no MFA device on disk" message.
        if let hint, !hint.isEmpty {
            return hint
        }
        return "No MFA device was found in ~/.aws/config or ~/.aws/credentials for \(profileDisplay). Paste the device ARN from IAM (Console → Security credentials → MFA)."
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 18) {
            HStack(alignment: .top, spacing: 14) {
                Image(systemName: "person.badge.key.fill")
                    .font(.system(size: 26))
                    .foregroundStyle(.secondary)
                VStack(alignment: .leading, spacing: 6) {
                    Text("MFA device ARN")
                        .font(.title3.weight(.semibold))
                    Text(bodyText)
                        .font(.callout)
                        .foregroundStyle(.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                }
            }

            TextField("arn:aws:iam::123456789012:mfa/username", text: $arn)
                .textFieldStyle(.roundedBorder)
                .focused($arnFocused)
                .onSubmit { if !arn.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty { onSubmit(arn) } }

            HStack {
                Button("Cancel") { onCancel() }
                    .keyboardShortcut(.cancelAction)
                Spacer()
                Button("Continue") {
                    onSubmit(arn)
                }
                .keyboardShortcut(.defaultAction)
                .buttonStyle(.borderedProminent)
                .disabled(arn.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
            }
        }
        .padding(24)
        .frame(minWidth: 380)
        .background(Color(nsColor: .windowBackgroundColor))
        .onAppear {
            arnFocused = true
            DispatchQueue.main.asyncAfter(deadline: .now() + 0.05) {
                arnFocused = true
            }
        }
    }
}

/// Picker shown when `IAM:ListMFADevices` returns more than one device. Picking the
/// wrong one would silently bind the wrong factor, so we never auto-pick on N>1.
private struct MFADevicePickerPanelView: View {
    let profileDisplay: String
    let devices: [String]
    let onSelect: (String) -> Void
    let onCancel: () -> Void

    @State private var selected: String?

    var body: some View {
        VStack(alignment: .leading, spacing: 18) {
            HStack(alignment: .top, spacing: 14) {
                Image(systemName: "person.2.badge.key.fill")
                    .font(.system(size: 26))
                    .foregroundStyle(.secondary)
                VStack(alignment: .leading, spacing: 6) {
                    Text("Choose MFA device")
                        .font(.title3.weight(.semibold))
                    Text("Profile \"\(profileDisplay)\" has multiple MFA devices. Pick the one you want to use; we'll save it to ~/.aws/credentials so you won't be asked again.")
                        .font(.callout)
                        .foregroundStyle(.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                }
            }

            VStack(alignment: .leading, spacing: 8) {
                ForEach(devices, id: \.self) { device in
                    Button {
                        selected = device
                    } label: {
                        HStack(alignment: .top, spacing: 10) {
                            Image(systemName: selected == device ? "largecircle.fill.circle" : "circle")
                                .font(.system(size: 16))
                                .foregroundStyle(selected == device ? Color.accentColor : Color.secondary)
                            Text(device)
                                .font(.system(.body, design: .monospaced))
                                .foregroundStyle(.primary)
                                .multilineTextAlignment(.leading)
                                .fixedSize(horizontal: false, vertical: true)
                        }
                        .padding(.vertical, 4)
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .contentShape(Rectangle())
                    }
                    .buttonStyle(.plain)
                }
            }

            HStack {
                Button("Cancel") { onCancel() }
                    .keyboardShortcut(.cancelAction)
                Spacer()
                Button("Use this device") {
                    if let s = selected { onSelect(s) }
                }
                .keyboardShortcut(.defaultAction)
                .buttonStyle(.borderedProminent)
                .disabled(selected == nil)
            }
        }
        .padding(24)
        .frame(minWidth: 420)
        .background(Color(nsColor: .windowBackgroundColor))
    }
}
