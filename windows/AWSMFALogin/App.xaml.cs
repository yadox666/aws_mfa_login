using System;
using System.Threading;
using AWSMFALogin.Sources;
// `Application` exists in both WPF and WinForms when both are enabled; alias to WPF here.
using Application = System.Windows.Application;
using StartupEventArgs = System.Windows.StartupEventArgs;
using ExitEventArgs = System.Windows.ExitEventArgs;

namespace AWSMFALogin;

public partial class App : Application
{
    private TrayManager? _tray;
    private Mutex? _singleInstanceMutex;

    protected override void OnStartup(StartupEventArgs e)
    {
        base.OnStartup(e);

        // Single-instance guard: avoid two tray icons if the user double-launches.
        _singleInstanceMutex = new Mutex(initiallyOwned: true, name: "Local\\AWSMFALogin.SingleInstance", out var createdNew);
        if (!createdNew)
        {
            Shutdown();
            return;
        }

        AppLogger.Info("AWS MFA Login launched");

        DispatcherUnhandledException += (_, args) =>
        {
            AppLogger.Error($"Unhandled UI exception: {args.Exception.Message}");
            args.Handled = true;
        };
        AppDomain.CurrentDomain.UnhandledException += (_, args) =>
        {
            if (args.ExceptionObject is Exception ex)
            {
                AppLogger.Error($"Unhandled domain exception: {ex.Message}");
            }
        };

        _tray = new TrayManager();
        _tray.Start();
    }

    protected override void OnExit(ExitEventArgs e)
    {
        _tray?.Dispose();
        _singleInstanceMutex?.ReleaseMutex();
        _singleInstanceMutex?.Dispose();
        base.OnExit(e);
    }
}
