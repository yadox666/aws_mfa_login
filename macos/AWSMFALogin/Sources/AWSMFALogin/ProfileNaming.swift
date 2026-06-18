import Foundation

enum ProfileNaming {
    static func displayName(longTermProfile: String) -> String {
        longTermProfile.hasSuffix(MFAConstants.longTermSuffix)
            ? String(longTermProfile.dropLast(MFAConstants.longTermSuffix.count))
            : longTermProfile
    }

    static func longTermName(displayName: String) -> String {
        displayName.hasSuffix(MFAConstants.longTermSuffix)
            ? displayName
            : displayName + MFAConstants.longTermSuffix
    }

    /// ~/.aws/config section header name for a profile (long-term name as stored in credentials).
    static func configSectionName(forProfile profile: String) -> String {
        profile == "default" ? "default" : "profile \(profile)"
    }
}
