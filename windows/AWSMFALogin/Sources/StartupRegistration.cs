using System;
using Microsoft.Win32;

namespace AWSMFALogin.Sources;

/// <summary>
/// Open-at-login implementation via the per-user <c>Run</c> key. We deliberately use HKCU so the
/// app never needs administrator rights at install or toggle time.
/// </summary>
internal static class StartupRegistration
{
    private const string RunKeyPath = @"Software\Microsoft\Windows\CurrentVersion\Run";
    private const string ValueName = "AWSMFALogin";

    public static bool IsEnabled()
    {
        try
        {
            using var key = Registry.CurrentUser.OpenSubKey(RunKeyPath, writable: false);
            var existing = key?.GetValue(ValueName) as string;
            return !string.IsNullOrWhiteSpace(existing);
        }
        catch (Exception ex)
        {
            AppLogger.Warning($"Could not read Run key: {ex.Message}");
            return false;
        }
    }

    /// <summary>The raw command currently stored under the <c>Run</c> value, or null if absent.</summary>
    public static string? CurrentCommand()
    {
        try
        {
            using var key = Registry.CurrentUser.OpenSubKey(RunKeyPath, writable: false);
            return key?.GetValue(ValueName) as string;
        }
        catch (Exception ex)
        {
            AppLogger.Warning($"Could not read Run key value: {ex.Message}");
            return null;
        }
    }

    public static void SetEnabled(bool enabled, string executablePath)
    {
        try
        {
            using var key = Registry.CurrentUser.CreateSubKey(RunKeyPath, writable: true)
                            ?? throw new InvalidOperationException("Could not open HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run for writing.");
            if (enabled)
            {
                // Quote the path so spaces in the install location do not split arguments.
                key.SetValue(ValueName, $"\"{executablePath}\"", RegistryValueKind.String);
            }
            else
            {
                if (key.GetValue(ValueName) != null)
                {
                    key.DeleteValue(ValueName, throwOnMissingValue: false);
                }
            }
        }
        catch (Exception ex)
        {
            AppLogger.Error($"Could not toggle Open at Login: {ex.Message}");
            throw;
        }
    }
}
