import Foundation

enum MFAConstants {
    static let longTermSuffix = "-long-term"
    static let defaultSessionDurationSeconds = 43_200
    static let mfaTokenLength = 6
    static let mfaMaxAttempts = 3

    /// Key-age thresholds for IAM rotation prompts come from app preferences (`UserDefaults`), falling back to env (`AWS_KEY_EXPIRATION_DAYS` / `AWS_KEY_WARNING_DAYS`) then built‑in defaults.

    /// Sentinel strings written into a freshly created `~/.aws/credentials`. The
    /// orchestrator refuses to sign in any profile whose `aws_access_key_id`,
    /// `aws_secret_access_key`, `mfa_serial` or `aws_mfa_device` still equals one of
    /// these placeholders, so the user can't accidentally call STS with `AKIA_KEY_HERE`.
    enum CredentialPlaceholders {
        static let accessKeyId = "AKIA_KEY_HERE"
        static let secretAccessKey = "YOUR_SECRET_HERE"
        static let mfaDevice = "MFA_ARN_HERE"

        static let all: Set<String> = [accessKeyId, secretAccessKey, mfaDevice]
    }

    /// Boilerplate written when the user picks "Edit credentials file" and the file
    /// doesn't exist yet. Mirrors the standard `aws configure` layout but uses the
    /// `-long-term` suffix this app expects, and explicit placeholders so we can
    /// detect "still needs editing" later.
    static let credentialsTemplate: String = """
    [san-stg-long-term]
    aws_access_key_id = \(CredentialPlaceholders.accessKeyId)
    aws_secret_access_key = \(CredentialPlaceholders.secretAccessKey)
    aws_mfa_device = \(CredentialPlaceholders.mfaDevice)
    """

    static var awsCredentialsURL: URL {
        FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent(".aws/credentials")
    }

    static var awsConfigURL: URL {
        FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent(".aws/config")
    }

    static var deactivatedCredentialsURL: URL {
        FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent(".aws/credentials.deactivated")
    }

    static func logDirectoryURL() -> URL {
        let appSupport = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first
            ?? FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent("Library/Application Support")
        let dir = appSupport.appendingPathComponent("AWSMFALogin/logs", isDirectory: true)
        try? FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        return dir
    }
}
