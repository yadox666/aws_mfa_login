using System;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Text;

namespace AWSMFALogin.Sources;

internal static class AppLogger
{
    private static readonly object FileLock = new();

    public static void Debug(string message) => Trace.WriteLine($"[DEBUG] {message}");

    public static void Info(string message) => Append("INFO", message);

    public static void Warning(string message) => Append("WARN", message);

    public static void Error(string message) => Append("ERROR", message);

    private static void Append(string level, string message)
    {
        try
        {
            var line = $"{DateTime.UtcNow:O} {level} {message}{Environment.NewLine}";
            var path = Path.Combine(MfaConstants.LogDirectory(), $"aws_mfa_{DateTime.UtcNow.ToString("yyyyMMdd", CultureInfo.InvariantCulture)}.log");
            lock (FileLock)
            {
                File.AppendAllText(path, line, Encoding.UTF8);
            }
            Trace.WriteLine($"[{level}] {message}");
        }
        catch
        {
            // Logging must never throw into the UI flow.
        }
    }
}
