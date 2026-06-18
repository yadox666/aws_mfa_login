import Foundation
import SotoCore
import SotoIAM
import SotoSTS

enum AWSCloudCalls {
    private static func awsRegion(_ raw: String) -> Region {
        Region(rawValue: raw)
    }

    static func getSessionToken(
        region: String,
        accessKeyId: String,
        secretAccessKey: String,
        durationSeconds: Int,
        serialNumber: String,
        tokenCode: String
    ) async throws -> MFATemporaryCredentials {
        let client = AWSClient(
            credentialProvider: .static(accessKeyId: accessKeyId, secretAccessKey: secretAccessKey),
            httpClientProvider: .createNew
        )
        let sts = STS(client: client, region: awsRegion(region))
        do {
            let req = STS.GetSessionTokenRequest(
                durationSeconds: durationSeconds,
                serialNumber: serialNumber,
                tokenCode: tokenCode
            )
            let out = try await sts.getSessionToken(req)
            guard let c = out.credentials else {
                try? await client.shutdown()
                throw AWSError.invalidCredentialResponse
            }
            let result = MFATemporaryCredentials(
                accessKeyId: c.accessKeyId,
                secretAccessKey: c.secretAccessKey,
                sessionToken: c.sessionToken,
                expiration: c.expiration
            )
            try await client.shutdown()
            return result
        } catch {
            try? await client.shutdown()
            throw error
        }
    }

    static func callerSummary(
        region: String,
        accessKeyId: String,
        secretAccessKey: String,
        sessionToken: String
    ) async throws -> String {
        let client = AWSClient(
            credentialProvider: .static(accessKeyId: accessKeyId, secretAccessKey: secretAccessKey, sessionToken: sessionToken),
            httpClientProvider: .createNew
        )
        let sts = STS(client: client, region: awsRegion(region))
        do {
            let out = try await sts.getCallerIdentity(.init())
            let account = out.account ?? "unknown"
            let arn = out.arn ?? ""
            let user = extractUsername(from: arn)
            let summary = "\(user) · Account \(account)"
            try await client.shutdown()
            return summary
        } catch {
            try? await client.shutdown()
            throw error
        }
    }

    static func withIAMClient(
        accessKeyId: String,
        secretAccessKey: String,
        sessionToken: String,
        job: (IAM) async throws -> Void
    ) async {
        let client = AWSClient(
            credentialProvider: .static(accessKeyId: accessKeyId, secretAccessKey: secretAccessKey, sessionToken: sessionToken),
            httpClientProvider: .createNew
        )
        let iam = IAM(client: client)
        do {
            try await job(iam)
        } catch {
            AppLogger.warning("IAM workflow failed: \(error.localizedDescription)")
        }
        try? await client.shutdown()
    }

    /// Best-effort identity + key-age lookup for the menu header.
    ///
    /// Always tries `STS:GetCallerIdentity` (no MFA needed with valid long-term keys).
    /// Then attempts `IAM:ListAccessKeys` to learn the create date of `currentAccessKeyId`;
    /// failures here are common when the IAM user has an MFA-required policy and
    /// no `sessionToken` is supplied — in that case account/user are still returned.
    static func fetchProfileMetadata(
        region: String,
        accessKeyId: String,
        secretAccessKey: String,
        sessionToken: String?,
        currentAccessKeyId: String
    ) async -> ProfileMetadata {
        let provider: CredentialProviderFactory
        if let token = sessionToken, !token.isEmpty {
            provider = .static(accessKeyId: accessKeyId, secretAccessKey: secretAccessKey, sessionToken: token)
        } else {
            provider = .static(accessKeyId: accessKeyId, secretAccessKey: secretAccessKey)
        }
        let client = AWSClient(credentialProvider: provider, httpClientProvider: .createNew)
        var meta = ProfileMetadata()

        let sts = STS(client: client, region: awsRegion(region))
        do {
            let ident = try await sts.getCallerIdentity(.init())
            meta.accountId = ident.account
            if let arn = ident.arn {
                meta.userName = extractUsername(from: arn)
            }
        } catch {
            AppLogger.debug("metadata: STS GetCallerIdentity failed: \(error.localizedDescription)")
        }

        let iam = IAM(client: client)
        do {
            let listed = try await iam.listAccessKeys(IAM.ListAccessKeysRequest())
            if let match = listed.accessKeyMetadata.first(where: { $0.accessKeyId == currentAccessKeyId }) {
                meta.accessKeyId = match.accessKeyId
                meta.keyCreatedAt = match.createDate
                if meta.userName == nil { meta.userName = match.userName }
            } else if let first = listed.accessKeyMetadata.first {
                meta.accessKeyId = first.accessKeyId
                meta.keyCreatedAt = first.createDate
                if meta.userName == nil { meta.userName = first.userName }
            }
        } catch {
            AppLogger.debug("metadata: IAM ListAccessKeys failed (often MFA-required): \(error.localizedDescription)")
        }

        try? await client.shutdown()
        meta.lastFetched = Date()
        return meta
    }

    private static func extractUsername(from arn: String) -> String {
        if let range = arn.range(of: ":user/") {
            return String(arn[range.upperBound...])
        }
        if let range = arn.range(of: ":assumed-role/") {
            let rest = String(arn[range.upperBound...])
            return rest.split(separator: "/").first.map(String.init) ?? rest
        }
        if arn.contains("arn:aws:sts::") {
            return arn.split(separator: "/").last.map(String.init) ?? arn
        }
        return arn.isEmpty ? "unknown" : arn
    }

    static func isLikelyMFATokenFailure(_ error: Error) -> Bool {
        let text = String(describing: error)
        return text.contains("AccessDenied")
            || text.contains("InvalidIdentityToken")
            || text.contains("ValidationError")
    }

    /// Outcome of a `listMFADevicesForCaller` call. Distinguishing AccessDenied / MFA-required
    /// from generic transport failures lets the orchestrator fall back to the manual ARN
    /// prompt with a precise hint instead of a vague "could not auto-discover".
    enum ListMFADevicesError: Error {
        /// IAM policy denies `iam:ListMFADevices` (or requires MFA for it). The user has to
        /// paste the ARN manually this once; we'll cache it after.
        case accessDenied(String)
        /// Any other network / SDK error. We still fall back to the manual prompt.
        case other(Error)
    }

    /// Auto-discover the calling IAM user's MFA devices using long-term keys.
    ///
    /// The AWS-recommended IAM template grants `iam:ListMFADevices` without MFA so users can
    /// bootstrap their own MFA from the console. When that holds (the common case), we can
    /// skip asking the user for the ARN entirely and persist the discovered serial back into
    /// `~/.aws/credentials`.
    ///
    /// Returns `[serialNumber]` (one entry for virtual MFAs as ARN, hardware token serial for
    /// physical devices). An empty array means "no MFA devices configured" — different from a
    /// permissions error, so callers can decide whether to show the "enable MFA in IAM first"
    /// hint or the "paste ARN" fallback.
    static func listMFADevicesForCaller(
        accessKeyId: String,
        secretAccessKey: String
    ) async throws -> [String] {
        let client = AWSClient(
            credentialProvider: .static(accessKeyId: accessKeyId, secretAccessKey: secretAccessKey),
            httpClientProvider: .createNew
        )
        // IAM is a global service in Soto — no region argument here, matches the
        // existing `withIAMClient` factory.
        let iam = IAM(client: client)
        do {
            // Empty UserName → IAM infers the caller from the credentials, exactly what we want.
            let resp = try await iam.listMFADevices(IAM.ListMFADevicesRequest())
            try await client.shutdown()
            // `MFADevice.serialNumber` is the only field we need; compactMap to drop any
            // entries with nil/empty serials defensively.
            return resp.mfaDevices.compactMap { device in
                let s = device.serialNumber.trimmingCharacters(in: .whitespacesAndNewlines)
                return s.isEmpty ? nil : s
            }
        } catch {
            try? await client.shutdown()
            let text = String(describing: error)
            if text.contains("AccessDenied")
                || text.contains("ExplicitDeny")
                || text.contains("MultiFactorAuthentication")
                || text.contains("MultiFactorAuthRequired")
            {
                throw ListMFADevicesError.accessDenied(text)
            }
            throw ListMFADevicesError.other(error)
        }
    }
}
