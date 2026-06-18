import Foundation

/// STS MFA session credentials written to the display-name profile (matches Python tool behavior).
struct MFATemporaryCredentials: Sendable {
    let accessKeyId: String
    let secretAccessKey: String
    let sessionToken: String
    let expiration: Date
}
