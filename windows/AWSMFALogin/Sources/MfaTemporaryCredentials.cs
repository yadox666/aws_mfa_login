using System;

namespace AWSMFALogin.Sources;

/// <summary>
/// STS MFA session credentials written to the display-name profile (matches Python tool behaviour).
/// </summary>
internal readonly record struct MfaTemporaryCredentials(
    string AccessKeyId,
    string SecretAccessKey,
    string SessionToken,
    DateTime Expiration);
