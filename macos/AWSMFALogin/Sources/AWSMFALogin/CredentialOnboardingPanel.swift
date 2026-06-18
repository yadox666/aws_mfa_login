import AppKit
import Combine
import SwiftUI

// MARK: - Regex patterns

/// Central place for all field-level format rules used during onboarding validation.
private enum CredentialRegex {
    /// AWS long-term access key ID: always starts with `AKIA`, followed by exactly 16
    /// uppercase letters or digits (total 20 characters).
    static let accessKeyIdPattern   = #"^AKIA[A-Z0-9]{16}$"#

    /// AWS secret access key: exactly 40 characters, alphanumeric plus `+` and `/`.
    static let secretKeyPattern     = #"^[A-Za-z0-9+/]{40}$"#

    /// Virtual MFA device ARN.  U2F / hardware security keys use a different identifier
    /// format (bare serial number), so we accept only the `…:mfa/…` ARN pattern here.
    static let mfaDeviceArnPattern  = #"^arn:aws:iam::[0-9]{12}:mfa/[A-Za-z0-9+=,.@_\-/]+$"#

    static func matches(_ value: String, pattern: String) -> Bool {
        value.range(of: pattern, options: .regularExpression) != nil
    }

    /// Used to pre-filter IAM:ListMFADevices results — keeps only virtual MFA ARNs and
    /// discards U2F / hardware-token serial numbers.
    static func isMFAArn(_ s: String) -> Bool {
        matches(s, pattern: mfaDeviceArnPattern)
    }
}

// MARK: - Per-profile validation state

/// Result of validating a single `[name-long-term]` section from the pasted text.
struct OnboardingProfileResult: Identifiable {
    enum MFAState {
        /// `aws_mfa_device` was already present and valid in the pasted block.
        case present(String)
        /// `aws_mfa_device` was absent but we discovered the ARN via IAM:ListMFADevices.
        case discovered(String)
        /// Multiple virtual MFA devices found — user must pick one.
        case ambiguous([String])
        /// IAM denied the lookup, no MFA devices, or no virtual device registered.
        case missing(String)
        /// Lookup is still in flight.
        case loading
    }

    let id: String                   // the long-term profile name (section header)
    let profileName: String
    var accessKeyId: String
    /// Per-field validation errors (empty = all fields pass regex).
    var fieldErrors: [String]
    var mfaState: MFAState

    var isReady: Bool {
        guard fieldErrors.isEmpty else { return false }
        switch mfaState {
        case .present, .discovered: return true
        default: return false
        }
    }

    var mfaDeviceArn: String? {
        switch mfaState {
        case .present(let s), .discovered(let s): return s
        default: return nil
        }
    }
}

// MARK: - Onboarding view-model

/// Parses the user's pasted credential block, validates every field with regex rules,
/// and resolves missing `aws_mfa_device` ARNs by calling `IAM:ListMFADevices`.
/// All mutation happens on `@MainActor`.
@MainActor
final class OnboardingModel: ObservableObject {
    @Published var pastedText: String = ""
    @Published private(set) var profiles: [OnboardingProfileResult] = []
    @Published private(set) var parseError: String?
    @Published private(set) var isValidating = false
    /// 0-based line indices that contain a validation error — used by the
    /// annotated text editor to draw soft-red line highlights.
    @Published private(set) var errorLineNumbers: Set<Int> = []

    var canSave: Bool {
        !profiles.isEmpty && profiles.allSatisfy(\.isReady) && !isValidating
    }

    private var validationTask: Task<Void, Never>?
    private var debounceTask: Task<Void, Never>?

    func textDidChange() {
        debounceTask?.cancel()
        debounceTask = Task {
            try? await Task.sleep(nanoseconds: 600_000_000)
            guard !Task.isCancelled else { return }
            await validate()
        }
    }

    func pickMFADevice(profileId: String, arn: String) {
        guard let idx = profiles.firstIndex(where: { $0.id == profileId }) else { return }
        profiles[idx].mfaState = .present(arn)
    }

    // MARK: Validation

    func validate() async {
        validationTask?.cancel()
        let text = pastedText.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !text.isEmpty else {
            profiles = []
            parseError = nil
            errorLineNumbers = []
            return
        }

        let parsed = AWSINIFile(contents: text)
        var candidates: [OnboardingProfileResult] = []
        var topLevelError: String?

        let allSectionNames = parsed.sections.map(\.name)
        let longTermNames   = allSectionNames.filter { $0.hasSuffix(MFAConstants.longTermSuffix) }

        // ── Section-header check ─────────────────────────────────────────────────
        if longTermNames.isEmpty {
            if allSectionNames.isEmpty {
                topLevelError = "No credential sections found. The block must start with a line like [myprofile\(MFAConstants.longTermSuffix)]."
            } else {
                let listed = allSectionNames.map { "[\($0)]" }.joined(separator: ", ")
                topLevelError = "Profile name must end with \"\(MFAConstants.longTermSuffix)\". Found: \(listed)."
            }
        }

        let placeholders = MFAConstants.CredentialPlaceholders.all

        for name in longTermNames {
            let keys = parsed.mergedKeys(section: name)
            var errors: [String] = []

            // ── aws_access_key_id ──────────────────────────────────────────────
            let akid = keys["aws_access_key_id"]?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
            if akid.isEmpty {
                errors.append("aws_access_key_id is missing.")
            } else if placeholders.contains(akid) {
                errors.append("aws_access_key_id still contains a placeholder — replace it with your real key.")
            } else if !CredentialRegex.matches(akid, pattern: CredentialRegex.accessKeyIdPattern) {
                errors.append("aws_access_key_id looks wrong — expected AKIA followed by 16 uppercase letters/digits (20 chars total). Got: \(akid.prefix(24)).")
            }

            // ── aws_secret_access_key ──────────────────────────────────────────
            let secret = keys["aws_secret_access_key"]?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
            if secret.isEmpty {
                errors.append("aws_secret_access_key is missing.")
            } else if placeholders.contains(secret) {
                errors.append("aws_secret_access_key still contains a placeholder — replace it with your real secret.")
            } else if !CredentialRegex.matches(secret, pattern: CredentialRegex.secretKeyPattern) {
                errors.append("aws_secret_access_key looks wrong — expected 40 alphanumeric/+/ characters. Got \(secret.count) chars.")
            }

            // ── aws_mfa_device (optional in paste; we auto-discover if absent) ─
            let rawDevice = keys["aws_mfa_device"]?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
            let mfaState: OnboardingProfileResult.MFAState

            if !rawDevice.isEmpty && !placeholders.contains(rawDevice) {
                if CredentialRegex.isMFAArn(rawDevice) {
                    mfaState = .present(rawDevice)
                } else {
                    errors.append("aws_mfa_device looks wrong — expected arn:aws:iam::NNNNNNNNNNNN:mfa/username. Got: \(rawDevice.prefix(60)).")
                    mfaState = .loading   // will not be used while errors is non-empty
                }
            } else {
                // Not provided or is a placeholder — attempt auto-discovery after structural pass.
                mfaState = errors.isEmpty ? .loading : .missing("Fix the errors above before auto-discovery can run.")
            }

            candidates.append(OnboardingProfileResult(
                id: name,
                profileName: name,
                accessKeyId: akid.isEmpty ? "—" : akid,
                fieldErrors: errors,
                mfaState: mfaState
            ))
        }

        parseError = topLevelError
        profiles = candidates
        errorLineNumbers = computeErrorLineNumbers(in: pastedText, candidates: candidates, allSectionNames: allSectionNames)

        // ── Auto-discover aws_mfa_device for valid profiles that lack it ────────
        let needsLookup = candidates.indices.filter { idx in
            guard candidates[idx].fieldErrors.isEmpty else { return false }
            if case .loading = candidates[idx].mfaState { return true }
            return false
        }
        guard !needsLookup.isEmpty else { return }

        isValidating = true
        validationTask = Task {
            await withTaskGroup(of: (Int, OnboardingProfileResult.MFAState).self) { group in
                for idx in needsLookup {
                    let profile = candidates[idx]
                    let akid    = profile.accessKeyId
                    let secret  = (parsed.mergedKeys(section: profile.id)["aws_secret_access_key"] ?? "")
                        .trimmingCharacters(in: .whitespacesAndNewlines)
                    group.addTask {
                        do {
                            let all = try await AWSCloudCalls.listMFADevicesForCaller(
                                accessKeyId: akid,
                                secretAccessKey: secret
                            )
                            // Keep only virtual MFA ARNs — ignore U2F / hardware tokens.
                            let virtual = all.filter(CredentialRegex.isMFAArn)
                            if virtual.count == 1 {
                                return (idx, .discovered(virtual[0]))
                            } else if virtual.count > 1 {
                                return (idx, .ambiguous(virtual))
                            } else if all.isEmpty {
                                return (idx, .missing("No MFA device found for this account. Enable a virtual MFA authenticator app in the AWS Console first."))
                            } else {
                                // All devices are non-virtual (U2F / hardware) — unsupported.
                                return (idx, .missing("No virtual MFA device found. This app requires an authenticator-app MFA device (arn:aws:iam::…:mfa/…). Hardware security keys are not supported."))
                            }
                        } catch AWSCloudCalls.ListMFADevicesError.accessDenied {
                            return (idx, .missing("AWS denied the MFA device lookup. Add aws_mfa_device = arn:aws:iam::…:mfa/… manually to the block above."))
                        } catch {
                            return (idx, .missing("Could not connect to AWS: \(error.localizedDescription)"))
                        }
                    }
                }
                for await (idx, state) in group {
                    if idx < self.profiles.count {
                        self.profiles[idx].mfaState = state
                    }
                }
            }
            self.isValidating = false
        }
    }

    // MARK: Error line computation

    /// Scan the raw text line-by-line and return 0-based indices of lines that contain
    /// a validation error (bad section header, invalid key value, placeholder, etc.).
    private func computeErrorLineNumbers(
        in text: String,
        candidates: [OnboardingProfileResult],
        allSectionNames: [String]
    ) -> Set<Int> {
        // Build a lookup: (sectionName, keyName) -> has error
        var badKeys = Set<String>()    // "sectionName::keyName"
        let placeholders = MFAConstants.CredentialPlaceholders.all

        for profile in candidates where !profile.fieldErrors.isEmpty {
            // Determine which keys triggered errors from the error messages.
            for err in profile.fieldErrors {
                if err.contains("aws_access_key_id")     { badKeys.insert("\(profile.id)::aws_access_key_id") }
                if err.contains("aws_secret_access_key") { badKeys.insert("\(profile.id)::aws_secret_access_key") }
                if err.contains("aws_mfa_device")        { badKeys.insert("\(profile.id)::aws_mfa_device") }
            }
        }

        var errorLines = Set<Int>()
        var currentSection: String? = nil

        for (lineIdx, rawLine) in text.components(separatedBy: "\n").enumerated() {
            let line = rawLine.trimmingCharacters(in: .whitespaces)
            if line.isEmpty || line.hasPrefix("#") || line.hasPrefix(";") { continue }

            if line.hasPrefix("[") && line.hasSuffix("]") {
                let name = String(line.dropFirst().dropLast())
                    .trimmingCharacters(in: .whitespaces)
                currentSection = name
                // Highlight section headers that are missing the -long-term suffix.
                if !name.hasSuffix(MFAConstants.longTermSuffix) {
                    errorLines.insert(lineIdx)
                }
            } else if line.contains("=") {
                // key = value line — validate regardless of whether we have a current section
                // (section-less keys are malformed but shouldn't crash the scanner).
                if let section = currentSection {
                    let eqIdx = line.firstIndex(of: "=")!
                    let key   = String(line[..<eqIdx]).trimmingCharacters(in: .whitespaces)
                    let value = String(line[line.index(after: eqIdx)...]).trimmingCharacters(in: .whitespaces)
                    let lookupKey = "\(section)::\(key)"
                    if badKeys.contains(lookupKey) || placeholders.contains(value) {
                        errorLines.insert(lineIdx)
                    }
                }
            } else {
                // The line is non-empty, not a comment, not a valid `[section]` header,
                // and contains no `=` — it cannot be parsed. Treat it as an error so the
                // user notices a missing `[` / `]` or stray text immediately.
                errorLines.insert(lineIdx)
            }
        }
        return errorLines
    }

    // MARK: Save

    /// Merge the validated profiles into `~/.aws/credentials`.
    /// Writes `aws_mfa_device` (never `mfa_serial`). Never logs credential content.
    func save() throws {
        var existing: AWSINIFile
        if FileManager.default.fileExists(atPath: MFAConstants.awsCredentialsURL.path) {
            existing = try AWSINIFile.load(url: MFAConstants.awsCredentialsURL)
        } else {
            existing = AWSINIFile()
        }

        let parsed = AWSINIFile(contents: pastedText)

        for profile in profiles {
            guard profile.isReady else { continue }
            var keys = parsed.mergedKeys(section: profile.id)

            // Normalise: always write aws_mfa_device; strip mfa_serial if the user
            // happened to paste it under the old key name.
            keys.removeValue(forKey: "mfa_serial")
            if let arn = profile.mfaDeviceArn {
                keys["aws_mfa_device"] = arn
            }

            existing.setSection(profile.id, merge: keys)
        }

        try existing.saveAtomic(to: MFAConstants.awsCredentialsURL)
    }
}

// MARK: - Annotated text editor

/// An `NSTextView`-backed editor that draws soft-red line highlights for invalid
/// credential lines using `NSLayoutManager` temporary attributes. Purely visual —
/// the underlying string is never modified by the highlighting.
private struct AnnotatedCredentialEditor: NSViewRepresentable {
    @Binding var text: String
    var errorLines: Set<Int>

    func makeCoordinator() -> Coordinator { Coordinator(self) }

    func makeNSView(context: Context) -> NSScrollView {
        let textView = NSTextView()
        textView.isEditable = true
        textView.isSelectable = true
        textView.isRichText = false
        textView.allowsUndo = true
        textView.font = NSFont.monospacedSystemFont(ofSize: NSFont.smallSystemFontSize + 1, weight: .regular)
        textView.textColor = NSColor.labelColor
        textView.backgroundColor = NSColor.textBackgroundColor
        textView.isAutomaticQuoteSubstitutionEnabled = false
        textView.isAutomaticDashSubstitutionEnabled = false
        textView.isAutomaticSpellingCorrectionEnabled = false
        textView.isGrammarCheckingEnabled = false
        textView.isAutomaticTextReplacementEnabled = false
        textView.isAutomaticDataDetectionEnabled = false
        textView.isAutomaticLinkDetectionEnabled = false
        textView.textContainerInset = NSSize(width: 4, height: 6)
        textView.delegate = context.coordinator

        let scroll = NSScrollView()
        scroll.documentView = textView
        scroll.hasVerticalScroller = true
        scroll.hasHorizontalScroller = false
        scroll.autohidesScrollers = true
        scroll.borderType = .noBorder
        scroll.translatesAutoresizingMaskIntoConstraints = false
        textView.autoresizingMask = [.width]
        textView.isVerticallyResizable = true
        textView.isHorizontallyResizable = false
        textView.maxSize = NSSize(width: CGFloat.greatestFiniteMagnitude,
                                  height: CGFloat.greatestFiniteMagnitude)
        textView.textContainer?.widthTracksTextView = true
        return scroll
    }

    func updateNSView(_ scroll: NSScrollView, context: Context) {
        guard let textView = scroll.documentView as? NSTextView else { return }
        // Sync text without clobbering selection / undo if unchanged.
        if textView.string != text {
            textView.string = text
        }
        applyLineHighlights(to: textView)
    }

    private func applyLineHighlights(to textView: NSTextView) {
        guard let layoutManager = textView.layoutManager,
              let textStorage   = textView.textStorage else { return }

        let fullRange = NSRange(location: 0, length: textStorage.length)
        // Remove any previous highlights first.
        layoutManager.removeTemporaryAttribute(.backgroundColor, forCharacterRange: fullRange)

        guard !errorLines.isEmpty else { return }

        let nsString = textStorage.string as NSString
        var lineIndex = 0
        var pos = 0

        while pos <= nsString.length {
            let lineRange: NSRange
            if pos < nsString.length {
                lineRange = nsString.lineRange(for: NSRange(location: pos, length: 0))
            } else {
                break
            }

            if errorLines.contains(lineIndex) {
                layoutManager.addTemporaryAttribute(
                    .backgroundColor,
                    value: NSColor.systemRed.withAlphaComponent(0.10),
                    forCharacterRange: lineRange
                )
            }

            pos = NSMaxRange(lineRange)
            lineIndex += 1
        }
    }

    final class Coordinator: NSObject, NSTextViewDelegate {
        var parent: AnnotatedCredentialEditor
        init(_ parent: AnnotatedCredentialEditor) { self.parent = parent }

        func textDidChange(_ notification: Notification) {
            guard let tv = notification.object as? NSTextView else { return }
            if parent.text != tv.string {
                parent.text = tv.string
            }
        }
    }
}

// MARK: - Window controller

@MainActor
final class CredentialOnboardingController {
    static let shared = CredentialOnboardingController()

    private var window: NSWindow?
    private var closeDelegate: OnboardingWindowCloseDelegate?
    private var onDismiss: (() -> Void)?

    func show(onDismiss: @escaping () -> Void) {
        self.onDismiss = onDismiss
        NSApp.activate(ignoringOtherApps: true)
        if let window {
            window.makeKeyAndOrderFront(nil)
            return
        }

        let vm      = OnboardingModel()
        let content = CredentialOnboardingView(model: vm) { [weak self] in self?.close() }
        let host    = NSHostingController(rootView: content)
        host.view.frame = CGRect(x: 0, y: 0, width: 600, height: 580)

        let panel = NSWindow(
            contentRect: NSRect(x: 0, y: 0, width: 600, height: 580),
            styleMask: [.titled, .closable, .resizable, .miniaturizable],
            backing: .buffered,
            defer: false
        )
        panel.title = "Set up AWS credentials"
        panel.contentViewController = host
        panel.center()
        panel.minSize = NSSize(width: 500, height: 460)
        panel.isReleasedWhenClosed = false

        let del = OnboardingWindowCloseDelegate { [weak self] in
            self?.window = nil
            self?.closeDelegate = nil
            self?.onDismiss?()
        }
        closeDelegate = del
        panel.delegate = del
        window = panel
        panel.makeKeyAndOrderFront(nil)
    }

    func close() {
        window?.close()
        window = nil
        closeDelegate = nil
        onDismiss?()
    }
}

private final class OnboardingWindowCloseDelegate: NSObject, NSWindowDelegate {
    private let onClose: () -> Void
    init(onClose: @escaping () -> Void) { self.onClose = onClose }
    func windowWillClose(_ notification: Notification) { onClose() }
}

// MARK: - SwiftUI view

struct CredentialOnboardingView: View {
    @ObservedObject var model: OnboardingModel
    let onDone: () -> Void

    @State private var saveError: String?
    @State private var showDevicePicker: OnboardingProfileResult?

    var body: some View {
        VStack(spacing: 0) {
            headerBar
            Divider()
            ScrollView {
                VStack(alignment: .leading, spacing: 20) {
                    instructionBlock
                    pasteArea
                    if !model.profiles.isEmpty || model.parseError != nil {
                        validationSection
                    }
                    if let err = saveError {
                        warningBanner(err)
                    }
                }
                .padding(24)
            }
            Divider()
            footerBar
        }
        .frame(minWidth: 500, minHeight: 460)
        .background(Color(nsColor: .windowBackgroundColor))
        .sheet(item: $showDevicePicker) { profile in
            if case .ambiguous(let devices) = profile.mfaState {
                MFADevicePickerSheet(
                    profileName: profile.profileName,
                    devices: devices
                ) { chosen in
                    model.pickMFADevice(profileId: profile.id, arn: chosen)
                    showDevicePicker = nil
                }
            }
        }
    }

    // MARK: Header

    private var headerBar: some View {
        HStack(spacing: 14) {
            Image(systemName: "key.fill")
                .font(.system(size: 28, weight: .semibold))
                .foregroundStyle(Color.accentColor)
                .frame(width: 36, height: 36)
            VStack(alignment: .leading, spacing: 2) {
                Text("Set up your AWS credentials")
                    .font(.title2.weight(.semibold))
                Text("Paste the block you received from your IT or cloud team below.")
                    .font(.subheadline)
                    .foregroundStyle(.secondary)
            }
            Spacer()
        }
        .padding(.horizontal, 24)
        .padding(.vertical, 16)
    }

    // MARK: Instruction block

    private var instructionBlock: some View {
        VStack(alignment: .leading, spacing: 8) {
            Label("What should I paste?", systemImage: "info.circle")
                .font(.subheadline.weight(.semibold))
                .foregroundStyle(Color.accentColor)
            Text("Your IT team will provide a block like the one below. Profile names must end with \"\(MFAConstants.longTermSuffix)\". The aws_mfa_device line is optional — we can auto-discover it.")
                .font(.callout)
                .foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true)
            exampleBlock
        }
        .padding(14)
        .background(
            RoundedRectangle(cornerRadius: 10, style: .continuous)
                .fill(Color(nsColor: .controlBackgroundColor))
        )
        .overlay(
            RoundedRectangle(cornerRadius: 10, style: .continuous)
                .stroke(Color(nsColor: .separatorColor), lineWidth: 1)
        )
    }

    private var exampleBlock: some View {
        Text(
            "[\u{200B}mycompany\(MFAConstants.longTermSuffix)]\n" +
            "aws_access_key_id     = AKIAIOSFODNN7EXAMPLE\n" +
            "aws_secret_access_key = wJalrXUtnFEMI/K7MDENG/bPxRfiCY…\n" +
            "aws_mfa_device        = arn:aws:iam::123456789012:mfa/john.doe"
        )
        .font(.system(.caption, design: .monospaced))
        .textSelection(.enabled)
        .padding(10)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(
            RoundedRectangle(cornerRadius: 7, style: .continuous)
                .fill(Color(nsColor: .textBackgroundColor))
        )
        .overlay(
            RoundedRectangle(cornerRadius: 7, style: .continuous)
                .stroke(Color(nsColor: .separatorColor), lineWidth: 1)
        )
    }

    // MARK: Paste area

    private var pasteArea: some View {
        VStack(alignment: .leading, spacing: 6) {
            Text("Paste credentials block")
                .font(.subheadline.weight(.semibold))
            ZStack(alignment: .topLeading) {
                if model.pastedText.isEmpty {
                    Text("Paste the block you received here…")
                        .font(.system(.callout, design: .monospaced))
                        .foregroundStyle(Color(nsColor: .placeholderTextColor))
                        .padding(.top, 14)
                        .padding(.leading, 9)
                        .allowsHitTesting(false)
                }
                AnnotatedCredentialEditor(
                    text: $model.pastedText,
                    errorLines: model.errorLineNumbers
                )
                .frame(minHeight: 120, maxHeight: 180)
                .onChange(of: model.pastedText) {
                    model.textDidChange()
                }
            }
            .background(
                RoundedRectangle(cornerRadius: 8, style: .continuous)
                    .fill(Color(nsColor: .textBackgroundColor))
            )
            .overlay(
                RoundedRectangle(cornerRadius: 8, style: .continuous)
                    .stroke(Color(nsColor: .separatorColor), lineWidth: 1)
            )
            .clipShape(RoundedRectangle(cornerRadius: 8, style: .continuous))
        }
    }

    // MARK: Validation section

    @ViewBuilder
    private var validationSection: some View {
        VStack(alignment: .leading, spacing: 10) {
            if let err = model.parseError {
                warningBanner(err)
            }
            if !model.profiles.isEmpty {
                VStack(alignment: .leading, spacing: 6) {
                    Text("Profiles found")
                        .font(.subheadline.weight(.semibold))
                    ForEach(model.profiles) { profile in
                        profileStatusRow(profile)
                    }
                }
            }
        }
    }

    private func profileStatusRow(_ profile: OnboardingProfileResult) -> some View {
        HStack(alignment: .top, spacing: 10) {
            rowIcon(for: profile)
                .frame(width: 20)

            VStack(alignment: .leading, spacing: 4) {
                // Header line
                HStack(spacing: 6) {
                    Text("[\(profile.profileName)]")
                        .font(.system(.callout, design: .monospaced).weight(.semibold))
                    if profile.accessKeyId != "—" {
                        Text("Key: \(profile.accessKeyId.prefix(8))…")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                }

                // Per-field errors (shown in red when regex fails)
                if !profile.fieldErrors.isEmpty {
                    VStack(alignment: .leading, spacing: 2) {
                        ForEach(profile.fieldErrors, id: \.self) { err in
                            Label(err, systemImage: "xmark.circle.fill")
                                .font(.caption)
                                .foregroundStyle(Color(nsColor: .systemRed))
                                .fixedSize(horizontal: false, vertical: true)
                        }
                    }
                } else {
                    mfaStatusLine(for: profile)
                }
            }

            Spacer()

            if case .ambiguous = profile.mfaState, profile.fieldErrors.isEmpty {
                Button("Choose device") {
                    showDevicePicker = profile
                }
                .buttonStyle(.bordered)
                .controlSize(.small)
            }
        }
        .padding(10)
        .background(
            RoundedRectangle(cornerRadius: 8, style: .continuous)
                .fill(rowBackground(for: profile))
        )
        .overlay(
            RoundedRectangle(cornerRadius: 8, style: .continuous)
                .stroke(rowBorder(for: profile), lineWidth: 1)
        )
    }

    @ViewBuilder
    private func rowIcon(for profile: OnboardingProfileResult) -> some View {
        if !profile.fieldErrors.isEmpty {
            Image(systemName: "xmark.circle.fill")
                .foregroundStyle(Color(nsColor: .systemRed))
        } else {
            switch profile.mfaState {
            case .present:
                Image(systemName: "checkmark.circle.fill")
                    .foregroundStyle(Color(nsColor: .systemGreen))
            case .discovered:
                Image(systemName: "wand.and.stars")
                    .foregroundStyle(Color(nsColor: .systemBlue))
            case .ambiguous:
                Image(systemName: "questionmark.circle.fill")
                    .foregroundStyle(Color(nsColor: .systemOrange))
            case .missing:
                Image(systemName: "exclamationmark.circle.fill")
                    .foregroundStyle(Color(nsColor: .systemRed))
            case .loading:
                ProgressView()
                    .scaleEffect(0.7)
                    .frame(width: 16, height: 16)
            }
        }
    }

    @ViewBuilder
    private func mfaStatusLine(for profile: OnboardingProfileResult) -> some View {
        switch profile.mfaState {
        case .present(let arn):
            Text("aws_mfa_device: \(arn)")
                .font(.caption)
                .foregroundStyle(.secondary)
        case .discovered(let arn):
            VStack(alignment: .leading, spacing: 1) {
                Text("Virtual MFA device auto-discovered via AWS")
                    .font(.caption.weight(.medium))
                    .foregroundStyle(Color(nsColor: .systemBlue))
                Text(arn)
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }
        case .ambiguous(let devices):
            Text("\(devices.count) virtual MFA devices found — press \"Choose device\" to select one.")
                .font(.caption)
                .foregroundStyle(Color(nsColor: .systemOrange))
        case .missing(let reason):
            Text(reason)
                .font(.caption)
                .foregroundStyle(Color(nsColor: .systemRed))
                .fixedSize(horizontal: false, vertical: true)
        case .loading:
            HStack(spacing: 4) {
                ProgressView().scaleEffect(0.6)
                Text("Looking up virtual MFA devices in AWS…")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }
        }
    }

    private func rowBackground(for profile: OnboardingProfileResult) -> Color {
        guard profile.fieldErrors.isEmpty else { return Color(nsColor: .systemRed).opacity(0.05) }
        switch profile.mfaState {
        case .present, .discovered: return Color(nsColor: .systemGreen).opacity(0.06)
        case .ambiguous:            return Color(nsColor: .systemOrange).opacity(0.06)
        case .missing:              return Color(nsColor: .systemRed).opacity(0.05)
        case .loading:              return Color(nsColor: .controlBackgroundColor)
        }
    }

    private func rowBorder(for profile: OnboardingProfileResult) -> Color {
        guard profile.fieldErrors.isEmpty else { return Color(nsColor: .systemRed).opacity(0.25) }
        switch profile.mfaState {
        case .present, .discovered: return Color(nsColor: .systemGreen).opacity(0.25)
        case .ambiguous:            return Color(nsColor: .systemOrange).opacity(0.25)
        case .missing:              return Color(nsColor: .systemRed).opacity(0.20)
        case .loading:              return Color(nsColor: .separatorColor)
        }
    }

    private func warningBanner(_ message: String) -> some View {
        HStack(alignment: .top, spacing: 8) {
            Image(systemName: "exclamationmark.triangle.fill")
                .foregroundStyle(Color(nsColor: .systemOrange))
            Text(message)
                .font(.callout)
                .foregroundStyle(.primary)
                .fixedSize(horizontal: false, vertical: true)
        }
        .padding(12)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(
            RoundedRectangle(cornerRadius: 8, style: .continuous)
                .fill(Color(nsColor: .systemOrange).opacity(0.08))
        )
        .overlay(
            RoundedRectangle(cornerRadius: 8, style: .continuous)
                .stroke(Color(nsColor: .systemOrange).opacity(0.3), lineWidth: 1)
        )
    }

    // MARK: Footer

    private var footerBar: some View {
        HStack {
            Button("Open credentials file instead…") {
                onDone()
                Task { @MainActor in
                    try? await Task.sleep(nanoseconds: 150_000_000)
                    NotificationCenter.default.post(name: .awsMFAOpenCredentialsFile, object: nil)
                }
            }
            .buttonStyle(.plain)
            .foregroundStyle(.secondary)

            Spacer()

            if model.isValidating {
                HStack(spacing: 6) {
                    ProgressView().scaleEffect(0.75)
                    Text("Checking with AWS…")
                        .font(.callout)
                        .foregroundStyle(.secondary)
                }
            }

            Button("Save and continue") {
                do {
                    try model.save()
                    saveError = nil
                    onDone()
                    NotificationCenter.default.post(name: .awsMFACredentialsSaved, object: nil)
                } catch {
                    saveError = "Could not write credentials file: \(error.localizedDescription)"
                }
            }
            .buttonStyle(.borderedProminent)
            .disabled(!model.canSave)
            .keyboardShortcut(.return, modifiers: [.command])
        }
        .padding(.horizontal, 24)
        .padding(.vertical, 14)
    }
}

// MARK: - MFA device picker sheet

private struct MFADevicePickerSheet: View {
    let profileName: String
    let devices: [String]           // already filtered to virtual ARNs only
    let onPick: (String) -> Void

    @State private var selected: String

    init(profileName: String, devices: [String], onPick: @escaping (String) -> Void) {
        self.profileName = profileName
        self.devices     = devices
        self.onPick      = onPick
        _selected = State(initialValue: devices[0])
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            Text("Multiple virtual MFA devices")
                .font(.title3.weight(.semibold))
            Text("[\(profileName)] has \(devices.count) virtual MFA (authenticator-app) devices registered in IAM. Pick the one you use to sign in.")
                .font(.callout)
                .foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true)

            Picker("Virtual MFA device", selection: $selected) {
                ForEach(devices, id: \.self) { d in Text(d).tag(d) }
            }
            .labelsHidden()
            .pickerStyle(.radioGroup)

            HStack {
                Spacer()
                Button("Use this device") { onPick(selected) }
                    .buttonStyle(.borderedProminent)
                    .keyboardShortcut(.return, modifiers: [])
            }
        }
        .padding(24)
        .frame(width: 500)
    }
}

// MARK: - Notification names

extension Notification.Name {
    static let awsMFAOpenCredentialsFile = Notification.Name("AWSMFALogin.openCredentialsFile")
    static let awsMFACredentialsSaved    = Notification.Name("AWSMFALogin.credentialsSaved")
}
