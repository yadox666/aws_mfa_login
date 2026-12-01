import AppKit
import Combine
import SwiftUI

// MARK: - View-model

/// Structured editor for a single AWS profile. Adds, edits, or deletes a
/// `[name-long-term]` section in `~/.aws/credentials` while reusing the exact same
/// field checks and MFA auto-discovery as the first-run onboarding panel.
///
/// All state lives on the main actor; the only off-main work is the `IAM:ListMFADevices`
/// network call, whose result is applied back on the main actor.
@MainActor
final class ProfileEditorModel: ObservableObject {

    /// What the top selector currently points at.
    enum Selection: Hashable {
        case newProfile
        case existing(String)        // long-term section name, e.g. "san-stg-long-term"
    }

    /// Resolution state of the profile's MFA device. Mirrors the onboarding states so the
    /// status UI reads identically.
    enum MFADeviceState: Equatable {
        case idle                    // nothing to resolve yet (fields incomplete)
        case present(String)         // a valid ARN is in the field
        case discovered(String)      // auto-discovered via IAM and filled in
        case ambiguous([String])     // several virtual devices — user must choose
        case missing(String)         // none found / denied / offline
        case loading                 // discovery in flight
    }

    // Selector
    @Published var selection: Selection = .newProfile {
        didSet {
            guard selection != oldValue else { return }
            loadSelection()
        }
    }
    @Published private(set) var existingLongTerms: [String] = []

    // Editable fields (profile name is a display name — never includes the suffix)
    @Published var profileName: String = "" { didSet { scheduleValidation() } }
    @Published var accessKeyId: String = "" { didSet { scheduleValidation() } }
    @Published var secretAccessKey: String = "" { didSet { scheduleValidation() } }
    @Published var mfaDevice: String = "" { didSet { scheduleValidation() } }

    // Validation output
    @Published private(set) var nameError: String?
    @Published private(set) var accessKeyError: String?
    @Published private(set) var secretError: String?
    @Published private(set) var mfaState: MFADeviceState = .idle
    @Published private(set) var isBusy = false

    // Transient banners
    @Published var saveError: String?
    @Published var infoMessage: String?

    /// Set while `loadSelection()` is repopulating fields so their `didSet` observers
    /// don't kick off redundant validation passes mid-load.
    private var isLoading = false
    private var validationTask: Task<Void, Never>?
    private var discoveryTask: Task<Void, Never>?

    /// True only when the currently selected profile is an existing one (delete + fixed name).
    var isEditingExisting: Bool {
        if case .existing = selection { return true }
        return false
    }

    /// The long-term section name currently being edited, if any.
    var editingLongTerm: String? {
        if case .existing(let lt) = selection { return lt }
        return nil
    }

    /// Display names already present in the file, excluding the one being edited so an
    /// edit that keeps the same name isn't flagged as a duplicate.
    private var otherDisplayNames: Set<String> {
        let editing = editingLongTerm
        return Set(existingLongTerms
            .filter { $0 != editing }
            .map { ProfileNaming.displayName(longTermProfile: $0) })
    }

    var canSave: Bool {
        guard !isBusy else { return false }
        guard nameError == nil, accessKeyError == nil, secretError == nil else { return false }
        guard !profileName.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else { return false }
        switch mfaState {
        case .present, .discovered: return true
        default: return false
        }
    }

    init() {
        reloadExistingProfiles(preferredSelection: nil)
    }

    // MARK: Loading

    /// Re-read the credentials file and refresh the selector list. Keeps the current
    /// selection when possible; otherwise falls back to `preferredSelection` or "new".
    func reloadExistingProfiles(preferredSelection: Selection?) {
        let cred = (try? AWSINIFile.load(url: MFAConstants.awsCredentialsURL)) ?? AWSINIFile()
        existingLongTerms = AWSCredentialLogic.longTermProfiles(from: cred)

        let desired = preferredSelection ?? selection
        switch desired {
        case .existing(let lt) where existingLongTerms.contains(lt):
            setSelectionSilently(.existing(lt))
        default:
            setSelectionSilently(.newProfile)
        }
        loadSelection()
    }

    /// Assign `selection` without triggering the didSet reload (we call `loadSelection`
    /// explicitly afterwards to control ordering).
    private func setSelectionSilently(_ new: Selection) {
        isLoading = true
        selection = new
        isLoading = false
    }

    /// Populate the editable fields from whatever the selector points at.
    private func loadSelection() {
        discoveryTask?.cancel()
        validationTask?.cancel()
        saveError = nil
        infoMessage = nil
        isLoading = true
        defer {
            isLoading = false
            runValidation()
        }

        switch selection {
        case .newProfile:
            profileName = ""
            accessKeyId = ""
            secretAccessKey = ""
            mfaDevice = ""
            mfaState = .idle

        case .existing(let lt):
            let cred = (try? AWSINIFile.load(url: MFAConstants.awsCredentialsURL)) ?? AWSINIFile()
            let keys = cred.mergedKeys(section: lt)
            profileName = ProfileNaming.displayName(longTermProfile: lt)
            accessKeyId = keys["aws_access_key_id"]?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
            secretAccessKey = keys["aws_secret_access_key"]?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
            let device = keys["aws_mfa_device"] ?? keys["mfa_serial"] ?? ""
            mfaDevice = device.trimmingCharacters(in: .whitespacesAndNewlines)
            mfaState = .idle
        }
    }

    // MARK: Validation

    private func scheduleValidation() {
        guard !isLoading else { return }
        runValidation()
    }

    /// Synchronous field checks + (debounced) MFA auto-discovery when the device field is
    /// empty but the keys are valid. Never throws; only updates published state.
    private func runValidation() {
        nameError = CredentialValidation.profileNameError(profileName, existingDisplayNames: otherDisplayNames)
        accessKeyError = CredentialValidation.accessKeyIdError(accessKeyId)
        secretError = CredentialValidation.secretAccessKeyError(secretAccessKey)

        let trimmedDevice = mfaDevice.trimmingCharacters(in: .whitespacesAndNewlines)

        // A non-empty device is validated directly; no network needed.
        if !trimmedDevice.isEmpty {
            discoveryTask?.cancel()
            if let deviceErr = CredentialValidation.mfaDeviceError(mfaDevice) {
                mfaState = .missing(deviceErr)
            } else {
                mfaState = .present(trimmedDevice)
            }
            return
        }

        // Device blank: we can only auto-discover once the keys themselves are valid.
        guard accessKeyError == nil, secretError == nil else {
            discoveryTask?.cancel()
            mfaState = .idle
            return
        }

        scheduleDiscovery()
    }

    /// Debounced `IAM:ListMFADevices` lookup for the current (valid) keys.
    private func scheduleDiscovery() {
        discoveryTask?.cancel()
        mfaState = .loading
        let akid = accessKeyId.trimmingCharacters(in: .whitespacesAndNewlines)
        let secret = secretAccessKey.trimmingCharacters(in: .whitespacesAndNewlines)

        discoveryTask = Task { [weak self] in
            try? await Task.sleep(nanoseconds: 600_000_000)
            guard !Task.isCancelled else { return }
            await self?.performDiscovery(accessKeyId: akid, secretAccessKey: secret)
        }
    }

    private func performDiscovery(accessKeyId akid: String, secretAccessKey secret: String) async {
        isBusy = true
        defer { isBusy = false }
        let resolved: MFADeviceState
        do {
            let all = try await AWSCloudCalls.listMFADevicesForCaller(
                accessKeyId: akid,
                secretAccessKey: secret
            )
            let virtual = all.filter(CredentialValidation.isMFAArn)
            if virtual.count == 1 {
                resolved = .discovered(virtual[0])
            } else if virtual.count > 1 {
                resolved = .ambiguous(virtual)
            } else if all.isEmpty {
                resolved = .missing("No MFA device found for this account. Enable a virtual MFA authenticator app in the AWS Console first.")
            } else {
                resolved = .missing("No virtual MFA device found. This app needs an authenticator-app MFA device (arn:aws:iam::…:mfa/…). Hardware security keys are not supported.")
            }
        } catch AWSCloudCalls.ListMFADevicesError.accessDenied {
            resolved = .missing("AWS denied the MFA device lookup. Paste the device ARN into the field above (arn:aws:iam::…:mfa/…).")
        } catch {
            resolved = .missing("Could not reach AWS: \(error.localizedDescription). Paste the device ARN manually or try again.")
        }

        // Guard against a stale result landing after the user changed the fields again.
        guard !Task.isCancelled else { return }
        let stillBlank = mfaDevice.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
        guard stillBlank else { return }
        mfaState = resolved
    }

    /// Called by the ambiguous-device picker sheet.
    func pickMFADevice(_ arn: String) {
        mfaDevice = arn
    }

    // MARK: Paste received credentials

    /// Outcome of trying to import a credentials block from the clipboard.
    enum PasteResult {
        /// At least one field was found. `importedLabels` names them for the banner; any
        /// missing field is left blank for the user to complete.
        case populated(profileName: String?, importedLabels: [String])
        case noProfileFound                 // clipboard had text but nothing recognizable
        case empty                          // clipboard had no text at all
    }

    /// Read the clipboard, pull out whatever profile fields it can find, and populate the
    /// editable fields — the same "paste the block your IT sent" convenience as onboarding,
    /// but tolerant of surrounding prose (e.g. an "AWS Virtual MFA Enrollment" message with
    /// `Account:` / `Device ARN:` lines and instructions around them).
    ///
    /// Only meaningful while adding a new profile; the caller gates on `isEditingExisting`.
    /// Fields are populated in one batch (suppressing per-field validation) and validated
    /// once at the end so we don't fire several redundant MFA lookups. Fields that weren't
    /// found in the clipboard are left untouched rather than cleared.
    @discardableResult
    func pasteReceivedCredentials() -> PasteResult {
        let raw = (NSPasteboard.general.string(forType: .string) ?? "")
            .trimmingCharacters(in: .whitespacesAndNewlines)
        guard !raw.isEmpty else { return .empty }

        let extracted = CredentialValidation.extractProfile(from: raw)
        guard !extracted.isEmpty else { return .noProfileFound }

        isLoading = true
        if let v = extracted.profileName { profileName = v }
        if let v = extracted.accessKeyId { accessKeyId = v }
        if let v = extracted.secretAccessKey { secretAccessKey = v }
        if let v = extracted.mfaDevice { mfaDevice = v }
        mfaState = .idle
        isLoading = false
        runValidation()

        return .populated(profileName: extracted.profileName, importedLabels: extracted.importedLabels)
    }

    // MARK: Save

    /// Merge the edited fields into `~/.aws/credentials`. Preserves any unmanaged keys
    /// already present in the section (e.g. `region`). Throws only on a real filesystem
    /// error — all input problems are surfaced through the validation state and blocked
    /// by `canSave` before we get here.
    func save() throws {
        let display = profileName.trimmingCharacters(in: .whitespacesAndNewlines)
        let longTerm = ProfileNaming.longTermName(displayName: display)
        let akid = accessKeyId.trimmingCharacters(in: .whitespacesAndNewlines)
        let secret = secretAccessKey.trimmingCharacters(in: .whitespacesAndNewlines)

        let resolvedDevice: String? = {
            switch mfaState {
            case .present(let s), .discovered(let s): return s
            default: return nil
            }
        }()

        var file: AWSINIFile
        if FileManager.default.fileExists(atPath: MFAConstants.awsCredentialsURL.path) {
            file = try AWSINIFile.load(url: MFAConstants.awsCredentialsURL)
        } else {
            file = AWSINIFile()
        }

        // Update the managed keys; unmanaged keys already in the section are untouched.
        var merged: [String: String] = [
            "aws_access_key_id": akid,
            "aws_secret_access_key": secret,
        ]
        if let device = resolvedDevice, !device.isEmpty {
            merged["aws_mfa_device"] = device
        }
        file.setSection(longTerm, merge: merged)

        // Normalise MFA storage: always write `aws_mfa_device`, drop any legacy
        // `mfa_serial`, and if the device was cleared remove the stored ARN entirely so
        // the next sign-in re-discovers it.
        if resolvedDevice == nil {
            file.removeKeys(section: longTerm, keys: ["aws_mfa_device"])
        }
        file.removeKeys(section: longTerm, keys: ["mfa_serial"])

        try file.saveAtomic(to: MFAConstants.awsCredentialsURL)

        reloadExistingProfiles(preferredSelection: .existing(longTerm))
        infoMessage = "Saved profile \"\(display)\"."
    }

    // MARK: Delete

    /// Remove the selected profile's long-term section, its MFA session section, and any
    /// matching `~/.aws/config` sections. Best-effort on config so a missing/locked
    /// config file never blocks the credentials deletion.
    func deleteSelectedProfile() throws {
        guard let longTerm = editingLongTerm else { return }
        let display = ProfileNaming.displayName(longTermProfile: longTerm)

        var file = try AWSINIFile.load(url: MFAConstants.awsCredentialsURL)
        file.removeSection(longTerm)     // [name-long-term]
        file.removeSection(display)      // [name] — the short-lived MFA session
        try file.saveAtomic(to: MFAConstants.awsCredentialsURL)

        // Config cleanup is optional and must not fail the operation.
        if FileManager.default.fileExists(atPath: MFAConstants.awsConfigURL.path),
           var config = try? AWSINIFile.load(url: MFAConstants.awsConfigURL) {
            var changed = false
            changed = config.removeSection(ProfileNaming.configSectionName(forProfile: longTerm)) || changed
            changed = config.removeSection(ProfileNaming.configSectionName(forProfile: display)) || changed
            if changed { try? config.saveAtomic(to: MFAConstants.awsConfigURL) }
        }

        reloadExistingProfiles(preferredSelection: .newProfile)
        infoMessage = "Deleted profile \"\(display)\"."
    }
}

// MARK: - Window controller

@MainActor
final class ProfileEditorController {
    static let shared = ProfileEditorController()

    private var window: NSWindow?
    private var closeDelegate: EditorWindowCloseDelegate?
    private var onDismiss: (() -> Void)?

    func show(onDismiss: @escaping () -> Void) {
        self.onDismiss = onDismiss
        NSApp.activate(ignoringOtherApps: true)
        if let window {
            // Re-sync with disk in case profiles changed since it was last opened.
            (window.contentViewController as? NSHostingController<ProfileEditorView>)?
                .rootView.model.reloadExistingProfiles(preferredSelection: nil)
            window.makeKeyAndOrderFront(nil)
            return
        }

        let model = ProfileEditorModel()
        let content = ProfileEditorView(model: model) { [weak self] in self?.close() }
        let host = NSHostingController(rootView: content)
        host.view.frame = CGRect(x: 0, y: 0, width: 600, height: 620)

        let panel = NSWindow(
            contentRect: NSRect(x: 0, y: 0, width: 600, height: 620),
            styleMask: [.titled, .closable, .resizable, .miniaturizable],
            backing: .buffered,
            defer: false
        )
        panel.title = "Profile Editor"
        panel.contentViewController = host
        panel.center()
        panel.minSize = NSSize(width: 520, height: 520)
        panel.isReleasedWhenClosed = false

        let del = EditorWindowCloseDelegate { [weak self] in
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

private final class EditorWindowCloseDelegate: NSObject, NSWindowDelegate {
    private let onClose: () -> Void
    init(onClose: @escaping () -> Void) { self.onClose = onClose }
    func windowWillClose(_ notification: Notification) { onClose() }
}

// MARK: - SwiftUI view

struct ProfileEditorView: View {
    @ObservedObject var model: ProfileEditorModel
    let onDone: () -> Void

    @State private var showDevicePicker = false
    @State private var showDeleteConfirm = false
    @State private var revealSecret = false

    var body: some View {
        VStack(spacing: 0) {
            headerBar
            Divider()
            selectorBar
            Divider()
            ScrollView {
                VStack(alignment: .leading, spacing: 18) {
                    if !model.isEditingExisting {
                        pasteCard
                    }
                    formFields
                    mfaStatusBlock
                    if let info = model.infoMessage {
                        infoBanner(info)
                    }
                    if let err = model.saveError {
                        warningBanner(err)
                    }
                }
                .padding(24)
            }
            Divider()
            footerBar
        }
        .frame(minWidth: 520, minHeight: 520)
        .background(Color(nsColor: .windowBackgroundColor))
        .sheet(isPresented: $showDevicePicker) {
            if case .ambiguous(let devices) = model.mfaState {
                MFADevicePickerSheet(
                    profileName: model.profileName,
                    devices: devices
                ) { chosen in
                    model.pickMFADevice(chosen)
                    showDevicePicker = false
                }
            }
        }
        .sheet(isPresented: $showDeleteConfirm) {
            DeleteConfirmationSheet(
                profileDisplayName: model.profileName,
                onCancel: { showDeleteConfirm = false },
                onConfirm: {
                    showDeleteConfirm = false
                    do {
                        try model.deleteSelectedProfile()
                        model.saveError = nil
                        NotificationCenter.default.post(name: .awsMFACredentialsSaved, object: nil)
                    } catch {
                        model.saveError = "Could not delete profile: \(error.localizedDescription)"
                    }
                }
            )
        }
    }

    // MARK: Header

    private var headerBar: some View {
        HStack(spacing: 14) {
            Image(systemName: "person.crop.circle.badge.checkmark")
                .font(.system(size: 28, weight: .semibold))
                .foregroundStyle(Color.accentColor)
                .frame(width: 36, height: 36)
            VStack(alignment: .leading, spacing: 2) {
                Text("Profile Editor")
                    .font(.title2.weight(.semibold))
                Text("Add, edit, or remove an AWS profile in ~/.aws/credentials.")
                    .font(.subheadline)
                    .foregroundStyle(.secondary)
            }
            Spacer()
        }
        .padding(.horizontal, 24)
        .padding(.vertical, 16)
    }

    // MARK: Selector

    private var selectorBar: some View {
        HStack(spacing: 12) {
            Text("Profile")
                .font(.subheadline.weight(.semibold))
            Picker("Profile", selection: $model.selection) {
                Text("➕ Add new profile…").tag(ProfileEditorModel.Selection.newProfile)
                if !model.existingLongTerms.isEmpty {
                    Divider()
                    ForEach(model.existingLongTerms, id: \.self) { lt in
                        Text(ProfileNaming.displayName(longTermProfile: lt))
                            .tag(ProfileEditorModel.Selection.existing(lt))
                    }
                }
            }
            .labelsHidden()
            .frame(maxWidth: 280)

            Spacer()

            if model.isEditingExisting {
                Button(role: .destructive) {
                    showDeleteConfirm = true
                } label: {
                    Label("Delete…", systemImage: "trash")
                }
                .disabled(model.isBusy)
            }
        }
        .padding(.horizontal, 24)
        .padding(.vertical, 12)
    }

    // MARK: Form

    /// Field errors are only surfaced once the field has content, so a freshly opened
    /// "Add new profile…" form starts clean instead of shouting "required" on every row.
    /// Save stays disabled via `model.canSave` until everything is actually valid.
    private func shownError(_ error: String?, for value: String) -> String? {
        value.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty ? nil : error
    }

    // MARK: Paste card (new profiles only)

    /// One-click import for the credentials block IT sends over Password Pusher / Slack.
    /// Reads the clipboard, parses it, and fills the fields below so the user doesn't have
    /// to copy each value by hand.
    private var pasteCard: some View {
        HStack(alignment: .center, spacing: 12) {
            Image(systemName: "doc.on.clipboard")
                .font(.system(size: 20, weight: .semibold))
                .foregroundStyle(Color.accentColor)
                .frame(width: 26)
            VStack(alignment: .leading, spacing: 2) {
                Text("Received a credentials block?")
                    .font(.subheadline.weight(.semibold))
                Text("Copy the block your IT/cloud team sent, then paste it to fill the fields automatically.")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
            }
            Spacer(minLength: 8)
            Button {
                pasteReceivedCredentials()
            } label: {
                Label("Paste received credentials", systemImage: "clipboard")
            }
            .buttonStyle(.borderedProminent)
            .controlSize(.regular)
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

    /// Import from the clipboard and surface a friendly result banner.
    private func pasteReceivedCredentials() {
        switch model.pasteReceivedCredentials() {
        case .populated(let profileName, let labels):
            model.saveError = nil
            let what = labels.isEmpty ? "the details" : labels.joined(separator: ", ")
            let scope = (profileName?.isEmpty == false) ? " for \"\(profileName!)\"" : ""
            model.infoMessage = "Imported \(what)\(scope) from the clipboard. Fill in anything still missing, then press Add profile."
        case .noProfileFound:
            model.infoMessage = nil
            model.saveError = "Couldn't find any credential details in the clipboard. Copy the block or enrollment message your IT/cloud team sent (it contains an Account, an AKIA… key, and/or an arn:aws:iam:…:mfa/… device), then try again."
        case .empty:
            model.infoMessage = nil
            model.saveError = "The clipboard is empty. Copy the credentials block first, then press Paste received credentials."
        }
    }

    private var formFields: some View {
        VStack(alignment: .leading, spacing: 16) {
            field(
                title: "Profile name",
                systemImage: "textformat",
                error: shownError(model.nameError, for: model.profileName)
            ) {
                HStack(spacing: 6) {
                    TextField("e.g. cdc-prod", text: $model.profileName)
                        .textFieldStyle(.roundedBorder)
                        .disabled(model.isEditingExisting)
                    Text(MFAConstants.longTermSuffix)
                        .font(.system(.callout, design: .monospaced))
                        .foregroundStyle(.secondary)
                }
            }
            if model.isEditingExisting {
                Text("The profile name can't be changed. To rename, add a new profile and delete this one.")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }

            field(
                title: "Access key ID",
                systemImage: "key",
                error: shownError(model.accessKeyError, for: model.accessKeyId)
            ) {
                TextField("AKIA…", text: $model.accessKeyId)
                    .textFieldStyle(.roundedBorder)
                    .font(.system(.body, design: .monospaced))
                    .autocorrectionDisabled(true)
            }

            field(
                title: "Secret access key",
                systemImage: "lock",
                error: shownError(model.secretError, for: model.secretAccessKey)
            ) {
                HStack(spacing: 6) {
                    Group {
                        if revealSecret {
                            TextField("40-character secret", text: $model.secretAccessKey)
                        } else {
                            SecureField("40-character secret", text: $model.secretAccessKey)
                        }
                    }
                    .textFieldStyle(.roundedBorder)
                    .font(.system(.body, design: .monospaced))
                    .autocorrectionDisabled(true)

                    Button {
                        revealSecret.toggle()
                    } label: {
                        Image(systemName: revealSecret ? "eye.slash" : "eye")
                    }
                    .buttonStyle(.borderless)
                    .help(revealSecret ? "Hide secret" : "Show secret")
                }
            }

            field(
                title: "MFA device ARN",
                systemImage: "person.badge.key",
                error: nil
            ) {
                TextField("Leave blank to auto-discover", text: $model.mfaDevice)
                    .textFieldStyle(.roundedBorder)
                    .font(.system(.body, design: .monospaced))
                    .autocorrectionDisabled(true)
            }
        }
    }

    /// Labeled field wrapper with an optional inline error row.
    @ViewBuilder
    private func field<Content: View>(
        title: String,
        systemImage: String,
        error: String?,
        @ViewBuilder content: () -> Content
    ) -> some View {
        VStack(alignment: .leading, spacing: 6) {
            Label(title, systemImage: systemImage)
                .font(.subheadline.weight(.semibold))
            content()
            if let error {
                Label(error, systemImage: "xmark.circle.fill")
                    .font(.caption)
                    .foregroundStyle(Color(nsColor: .systemRed))
                    .fixedSize(horizontal: false, vertical: true)
            }
        }
    }

    // MARK: MFA status block

    @ViewBuilder
    private var mfaStatusBlock: some View {
        HStack(alignment: .top, spacing: 10) {
            mfaIcon
                .frame(width: 20)
            VStack(alignment: .leading, spacing: 2) {
                mfaStatusText
            }
            Spacer()
            if case .ambiguous = model.mfaState {
                Button("Choose device") { showDevicePicker = true }
                    .buttonStyle(.bordered)
                    .controlSize(.small)
            }
        }
        .padding(10)
        .background(
            RoundedRectangle(cornerRadius: 8, style: .continuous)
                .fill(mfaBackground)
        )
        .overlay(
            RoundedRectangle(cornerRadius: 8, style: .continuous)
                .stroke(mfaBorder, lineWidth: 1)
        )
    }

    @ViewBuilder
    private var mfaIcon: some View {
        switch model.mfaState {
        case .present:
            Image(systemName: "checkmark.circle.fill").foregroundStyle(Color(nsColor: .systemGreen))
        case .discovered:
            Image(systemName: "wand.and.stars").foregroundStyle(Color(nsColor: .systemBlue))
        case .ambiguous:
            Image(systemName: "questionmark.circle.fill").foregroundStyle(Color(nsColor: .systemOrange))
        case .missing:
            Image(systemName: "exclamationmark.circle.fill").foregroundStyle(Color(nsColor: .systemRed))
        case .loading:
            ProgressView().scaleEffect(0.7).frame(width: 16, height: 16)
        case .idle:
            Image(systemName: "person.badge.key").foregroundStyle(.secondary)
        }
    }

    @ViewBuilder
    private var mfaStatusText: some View {
        switch model.mfaState {
        case .present(let arn):
            Text("MFA device set")
                .font(.caption.weight(.medium))
                .foregroundStyle(Color(nsColor: .systemGreen))
            Text(arn).font(.caption).foregroundStyle(.secondary).textSelection(.enabled)
        case .discovered(let arn):
            Text("Virtual MFA device auto-discovered via AWS")
                .font(.caption.weight(.medium))
                .foregroundStyle(Color(nsColor: .systemBlue))
            Text(arn).font(.caption).foregroundStyle(.secondary).textSelection(.enabled)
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
                    .font(.caption).foregroundStyle(.secondary)
            }
        case .idle:
            Text("Enter a valid access key and secret to auto-discover the MFA device, or paste the ARN above.")
                .font(.caption)
                .foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true)
        }
    }

    private var mfaBackground: Color {
        switch model.mfaState {
        case .present, .discovered: return Color(nsColor: .systemGreen).opacity(0.06)
        case .ambiguous:            return Color(nsColor: .systemOrange).opacity(0.06)
        case .missing:              return Color(nsColor: .systemRed).opacity(0.05)
        case .loading, .idle:       return Color(nsColor: .controlBackgroundColor)
        }
    }

    private var mfaBorder: Color {
        switch model.mfaState {
        case .present, .discovered: return Color(nsColor: .systemGreen).opacity(0.25)
        case .ambiguous:            return Color(nsColor: .systemOrange).opacity(0.25)
        case .missing:              return Color(nsColor: .systemRed).opacity(0.20)
        case .loading, .idle:       return Color(nsColor: .separatorColor)
        }
    }

    // MARK: Banners

    private func infoBanner(_ message: String) -> some View {
        HStack(alignment: .top, spacing: 8) {
            Image(systemName: "checkmark.seal.fill")
                .foregroundStyle(Color(nsColor: .systemGreen))
            Text(message)
                .font(.callout)
                .fixedSize(horizontal: false, vertical: true)
        }
        .padding(12)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(
            RoundedRectangle(cornerRadius: 8, style: .continuous)
                .fill(Color(nsColor: .systemGreen).opacity(0.08))
        )
        .overlay(
            RoundedRectangle(cornerRadius: 8, style: .continuous)
                .stroke(Color(nsColor: .systemGreen).opacity(0.3), lineWidth: 1)
        )
    }

    private func warningBanner(_ message: String) -> some View {
        HStack(alignment: .top, spacing: 8) {
            Image(systemName: "exclamationmark.triangle.fill")
                .foregroundStyle(Color(nsColor: .systemOrange))
            Text(message)
                .font(.callout)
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
            Button("Done") { onDone() }
                .keyboardShortcut(.cancelAction)

            Spacer()

            if model.isBusy {
                HStack(spacing: 6) {
                    ProgressView().scaleEffect(0.75)
                    Text("Checking with AWS…")
                        .font(.callout)
                        .foregroundStyle(.secondary)
                }
            }

            Button(model.isEditingExisting ? "Save changes" : "Add profile") {
                do {
                    try model.save()
                    model.saveError = nil
                    NotificationCenter.default.post(name: .awsMFACredentialsSaved, object: nil)
                    onDone()
                } catch {
                    model.infoMessage = nil
                    model.saveError = "Could not write credentials file: \(error.localizedDescription)"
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

// MARK: - Delete confirmation sheet

/// Requires the user to type `DELETE` verbatim before the destructive action is enabled.
private struct DeleteConfirmationSheet: View {
    let profileDisplayName: String
    let onCancel: () -> Void
    let onConfirm: () -> Void

    private static let confirmWord = "DELETE"
    @State private var typed = ""
    @FocusState private var fieldFocused: Bool

    private var isConfirmed: Bool {
        typed.trimmingCharacters(in: .whitespacesAndNewlines) == Self.confirmWord
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            HStack(alignment: .top, spacing: 14) {
                Image(systemName: "exclamationmark.triangle.fill")
                    .font(.system(size: 26))
                    .foregroundStyle(Color(nsColor: .systemRed))
                VStack(alignment: .leading, spacing: 6) {
                    Text("Delete profile \"\(profileDisplayName)\"?")
                        .font(.title3.weight(.semibold))
                    Text("This removes the profile and its MFA session from ~/.aws/credentials (and matching ~/.aws/config entries). Your deactivated-key backup file is not touched. This can't be undone.")
                        .font(.callout)
                        .foregroundStyle(.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                }
            }

            VStack(alignment: .leading, spacing: 6) {
                Text("Type \(Self.confirmWord) to confirm")
                    .font(.subheadline.weight(.semibold))
                TextField(Self.confirmWord, text: $typed)
                    .textFieldStyle(.roundedBorder)
                    .autocorrectionDisabled(true)
                    .focused($fieldFocused)
                    .onSubmit { if isConfirmed { onConfirm() } }
            }

            HStack {
                Button("Cancel") { onCancel() }
                    .keyboardShortcut(.cancelAction)
                Spacer()
                Button(role: .destructive) {
                    onConfirm()
                } label: {
                    Text("Delete profile")
                }
                .buttonStyle(.borderedProminent)
                .tint(.red)
                .disabled(!isConfirmed)
                .keyboardShortcut(.defaultAction)
            }
        }
        .padding(24)
        .frame(width: 460)
        .onAppear {
            fieldFocused = true
            DispatchQueue.main.asyncAfter(deadline: .now() + 0.05) { fieldFocused = true }
        }
    }
}
