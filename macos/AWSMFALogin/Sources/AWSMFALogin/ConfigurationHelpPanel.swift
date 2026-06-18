import AppKit
import SwiftUI

/// Plain-language guide window opened from **Settings** (non-technical audience).
@MainActor
final class ConfigurationHelpPanelController {
    static let shared = ConfigurationHelpPanelController()

    private var window: NSWindow?
    /// Retained because `NSWindow.delegate` is weak.
    private var windowCloseDelegate: HelpWindowCloseDelegate?

    func show() {
        NSApp.activate(ignoringOtherApps: true)
        if let window {
            window.makeKeyAndOrderFront(nil)
            return
        }

        let root = ConfigurationHelpView()
        let host = NSHostingController(rootView: root)
        host.view.frame = CGRect(x: 0, y: 0, width: 580, height: 640)

        let panel = NSWindow(
            contentRect: NSRect(x: 0, y: 0, width: 580, height: 640),
            styleMask: [.titled, .closable, .resizable, .miniaturizable],
            backing: .buffered,
            defer: false
        )
        panel.title = "Setup guide — AWS credentials"
        panel.contentViewController = host
        panel.center()
        panel.minSize = NSSize(width: 480, height: 400)
        panel.isReleasedWhenClosed = false

        let del = HelpWindowCloseDelegate { [weak self] in
            guard let self else { return }
            self.window = nil
            self.windowCloseDelegate = nil
        }
        windowCloseDelegate = del
        panel.delegate = del

        window = panel
        panel.makeKeyAndOrderFront(nil)
    }
}

private final class HelpWindowCloseDelegate: NSObject, NSWindowDelegate {
    private let onClose: () -> Void
    init(onClose: @escaping () -> Void) {
        self.onClose = onClose
    }

    func windowWillClose(_ notification: Notification) {
        onClose()
    }
}

private struct MarkdownInlineText: View {
    let source: String
    var fontStyle: Font = .body
    var foreground: Color = .primary

    var body: some View {
        Group {
            if let attributed = try? AttributedString(
                markdown: source,
                options: AttributedString.MarkdownParsingOptions(interpretedSyntax: .inlineOnlyPreservingWhitespace)
            ) {
                Text(attributed)
            } else {
                Text(source)
            }
        }
        .font(fontStyle)
        .foregroundStyle(foreground)
        .fixedSize(horizontal: false, vertical: true)
    }
}

private struct ConfigurationHelpView: View {
    private let ltSuffix = MFAConstants.longTermSuffix

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 20) {
                headerBlock

                Divider()

                sectionBeforeYouStart

                numberedSection(
                    number: 1,
                    title: "Create access keys in the AWS website",
                    items: [
                        "Sign in to the AWS Console in your browser.",
                        "Click your **name** (top-right) → **Security credentials**.",
                        "Scroll to **Access keys** → **Create access key**.",
                        "Choose **Command Line Interface (CLI)** as the use case and complete the steps.",
                        "Copy the **Access key ID** and **Secret access key**. The secret is shown **only once** — paste it somewhere safe while you finish this setup.",
                    ]
                )

                numberedSection(
                    number: 2,
                    title: "Create the credentials file on your Mac",
                    items: [
                        "Open **Finder**.",
                        "Press **⌘⇧G** (*Go to Folder*) and type: `~/.aws` — press Return.",
                        "If that folder does not exist: go to your **Home** folder, create a new folder named `.aws` (it starts with a dot).",
                        "Inside `.aws`, create a plain text file named **`credentials`** with **no** “.txt” on the end. In **TextEdit**, use **Format → Make Plain Text** before saving.",
                        "**Tip:** In this app, choose **Settings → Edit credentials file** anytime you need to open or create that file.",
                    ]
                )

                numberedSection(
                    number: 3,
                    title: "Paste one sample account into credentials",
                    intro:
                        "Below is an example for a single workplace account. Replace every placeholder with your real values.",
                    trailing:
                        "The name in **square brackets** must end with **\(ltSuffix)**. After you sign in successfully, this app fills in a matching short profile (without that suffix) with temporary keys automatically."
                )

                CodeBlockView(
                    caption: "Example — ~/.aws/credentials",
                    text: """
                    [mycompany\(ltSuffix)]
                    aws_access_key_id = PASTE_ACCESS_KEY_ID_HERE
                    aws_secret_access_key = PASTE_SECRET_ACCESS_KEY_HERE
                    mfa_serial = arn:aws:iam::YOUR_ACCOUNT_ID:mfa/YOUR_IAM_USER_NAME
                    """
                )

                numberedSection(
                    number: 4,
                    title: "Find your MFA device address (ARN)",
                    items: [
                        "In the AWS Console → your **name** → **Security credentials**.",
                        "Under **Multi-factor authentication (MFA)** copy the device ARN.",
                        "It looks like: `arn:aws:iam::123456789012:mfa/your.name`",
                        "Paste that entire line after **`mfa_serial =`** in your credentials file (see example above).",
                        "If you do not have MFA yet, use **Assign MFA device** on that page and finish setup first.",
                    ]
                )

                numberedSection(
                    number: 5,
                    title: "Optional: default region (~/.aws/config)",
                    intro:
                        "Regions tell AWS which data center to use. If you want a default for this profile, add a **config** file next to credentials:",
                    trailing: nil
                )

                CodeBlockView(
                    caption: "Example — ~/.aws/config",
                    text: """
                    [profile mycompany\(ltSuffix)]
                    region = us-east-1
                    """
                )

                MarkdownInlineText(
                    source:
                        "Replace **mycompany\(ltSuffix)** if you chose a different profile name. Non-default profiles use `[profile …]` in **config**.",
                    fontStyle: .callout,
                    foreground: Color(nsColor: .secondaryLabelColor)
                )

                Divider()

                securityFooter
            }
            .padding(24)
            .frame(maxWidth: .infinity, alignment: .leading)
        }
        .background(Color(nsColor: .windowBackgroundColor))
    }

    private var headerBlock: some View {
        VStack(alignment: .leading, spacing: 8) {
            Label("Configure AWS MFA Login", systemImage: "doc.text.fill")
                .font(.title2.weight(.semibold))
            MarkdownInlineText(
                source:
                    "This short guide helps you prepare **`~/.aws/credentials`** so you can sign in with MFA from the menu bar.",
                fontStyle: .body,
                foreground: Color(nsColor: .secondaryLabelColor)
            )
        }
    }

    private var sectionBeforeYouStart: some View {
        VStack(alignment: .leading, spacing: 10) {
            Text("Before you start")
                .font(.title3.weight(.semibold))
            bulletRow("You need permission to create **access keys** for your IAM user.")
            bulletRow("**MFA** must be enabled on that IAM user (authenticator app or hardware device).")
            bulletRow("Never share your secret key or paste real keys into email or chat.")
        }
    }

    private func numberedSection(number: Int, title: String, items: [String]) -> some View {
        VStack(alignment: .leading, spacing: 10) {
            Text("Step \(number) — \(title)")
                .font(.title3.weight(.semibold))
            ForEach(Array(items.enumerated()), id: \.offset) { _, line in
                bulletRow(line)
            }
        }
    }

    private func numberedSection(number: Int, title: String, intro: String, trailing: String?) -> some View {
        VStack(alignment: .leading, spacing: 10) {
            Text("Step \(number) — \(title)")
                .font(.title3.weight(.semibold))
            MarkdownInlineText(source: intro)
            if let trailing {
                MarkdownInlineText(source: trailing, fontStyle: .callout, foreground: Color(nsColor: .secondaryLabelColor))
            }
        }
    }

    private func bulletRow(_ markdownLine: String) -> some View {
        HStack(alignment: .top, spacing: 10) {
            Text("•")
                .font(.body.weight(.semibold))
                .foregroundStyle(.tertiary)
            MarkdownInlineText(source: markdownLine)
        }
    }

    private var securityFooter: some View {
        VStack(alignment: .leading, spacing: 8) {
            Text("Security")
                .font(.headline)
            MarkdownInlineText(
                source:
                    "Treat **`~/.aws/credentials`** like a password file. Use **Finder → Get Info** if you want to restrict who can read it (your account should own it). This app never asks you to paste secrets into the chat.",
                fontStyle: .callout,
                foreground: Color(nsColor: .secondaryLabelColor)
            )
        }
    }
}

private struct CodeBlockView: View {
    let caption: String
    let text: String

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            Text(caption)
                .font(.subheadline.weight(.semibold))
                .foregroundStyle(.secondary)
            Text(text.trimmingCharacters(in: .newlines))
                .font(.system(.callout, design: .monospaced))
                .textSelection(.enabled)
                .padding(12)
                .frame(maxWidth: .infinity, alignment: .leading)
                .background(
                    RoundedRectangle(cornerRadius: 8, style: .continuous)
                        .fill(Color(nsColor: .textBackgroundColor))
                )
                .overlay(
                    RoundedRectangle(cornerRadius: 8, style: .continuous)
                        .stroke(Color(nsColor: .separatorColor), lineWidth: 1)
                )
        }
    }
}
