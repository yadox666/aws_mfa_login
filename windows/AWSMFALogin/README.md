# AWS MFA Login — Windows tray app

Native Windows system-tray utility that mirrors the Python CLI and the macOS menu-bar app.
Full cross-platform feature list: **[Native apps](../../README.md#native-apps-macos--windows)** in the repo root `README.md`.

Reads and writes `%USERPROFILE%\.aws\credentials` and `%USERPROFILE%\.aws\config`, shows compact MFA
windows, and logs to `%LOCALAPPDATA%\AWSMFALogin\logs\` (no secrets).

## Requirements

- Windows 10 or 11 (x64).
- To **build**: [.NET 8 SDK](https://dotnet.microsoft.com/download/dotnet/8.0) and PowerShell 7+
  (`pwsh`). The `dotnet publish` flag `--self-contained true` bundles the runtime into the
  produced `AWSMFALogin.exe`, so end users do **not** need .NET installed.
- To **package as an installer**: [Inno Setup 6](https://jrsoftware.org/isinfo.php)
  (`winget install JRSoftware.InnoSetup` works).

## Build the standalone executable

```powershell
cd windows\AWSMFALogin
pwsh -File scripts\build-app.ps1
```

This produces a single, self-contained executable at `dist\AWSMFALogin.exe` (~180 MB; bundles
the .NET 8 desktop runtime + AWS SDK). Double-click it to launch — the app lives in the
**system tray** (key icon near the clock); there is no taskbar window. Right- or left-click
the tray icon to open the menu.

The build script also generates `AppResources\AppIcon.ico` from the bundled
`AppResources\AppIconSource.png` using only PowerShell + `System.Drawing.Common`, so no
external image tools are required.

If you want a much smaller binary (~5 MB) and don't mind that end users install the
[.NET 8 Desktop runtime](https://dotnet.microsoft.com/download/dotnet/8.0/runtime) separately,
pass `-SelfContained $false`:

```powershell
pwsh -File scripts\build-app.ps1 -SelfContained $false
```

> The build also works from macOS or Linux thanks to `-p:EnableWindowsTargeting=true` (set
> automatically by the script). The resulting EXE is fully Windows-native and must still be
> *run* on Windows.

Marketing version comes from the repo root **`VERSION`** file via `Directory.Build.props`.

## Build the installer (recommended for distribution)

```powershell
cd windows\AWSMFALogin
pwsh -File scripts\make-installer.ps1
```

This:

1. Runs `build-app.ps1` to produce `dist\AWSMFALogin.exe`.
2. Compiles `installer\AWSMFALogin.iss` with Inno Setup → `dist\AWSMFALogin-Setup.exe`.
3. The resulting setup runs **without administrator rights** and installs into
   `%LOCALAPPDATA%\Programs\AWSMFALogin\` (per-user). It optionally registers the
   `HKCU\Software\Microsoft\Windows\CurrentVersion\Run` value for "Open at Login" if the user
   ticks the corresponding install task.

If Inno Setup is not on the machine, the script just emits a warning and stops after the
self-contained EXE is built; you can still distribute that EXE directly.

## What it does

- Discovers profiles in `~/.aws/credentials` whose section names end with **`-long-term`**.
- Shows **active / inactive / expired** session state in the tray menu with per-account IAM user,
  account ID, and key-age warnings when metadata is cached.
- Calls **`sts:GetSessionToken`** with long-term keys + TOTP code; writes temporary credentials
  under the short profile name.
- **MFA auto-discovery** via `iam:ListMFADevices` when `aws_mfa_device` is missing (TOTP only);
  caches the ARN in credentials. Manual ARN fallback if listing is denied.
- **Open AWS Console** — browser link to `https://<accountId>.signin.aws.amazon.com/console`
  (no federation or credential embedding).
- After sign-in: **`sts:GetCallerIdentity`**, **`iam:ListAccessKeys`** for rotation warnings,
  optional key rotation, and extra-key cleanup (same policy for rotation leftovers).
- **OS notifications** for expiring/expired sessions and rotation; clicking a notification can
  trigger forced sign-in. Optional **auto sign-in when session expires**.
- **Single instance** — a new launch replaces an older tray instance.
- Re-reads credentials every **60 s** locally; AWS metadata refresh only on menu open / after
  sign-in (60 s throttle per profile), not on the background timer.

## Settings

| Setting | Default | Range / notes |
|---|---|---|
| MFA session duration | 12 h | 15 min – **129,000 s** |
| Access key max age | 365 days | 1 – 365 |
| Rotation warning window | 30 days | ≥ 1 |
| Extra IAM keys | Ask each time | Ask / Deactivate / Delete |
| Open at Login | **enabled on first run** | `HKCU\...\Run` |
| Expiry notifications | on | Lead time: 5–60 min |
| Auto sign-in on expire | off | Opens MFA when session ends |

First launch seeds rotation thresholds from `AWS_KEY_EXPIRATION_DAYS` and `AWS_KEY_WARNING_DAYS`
if set. Version string in **Settings → About** matches repo **`VERSION`**.

Tray menu also includes **Edit credentials file** (creates template if missing), **How to setup
credentials**, and **Open logs folder**.

## Files written by the app

| Path | Purpose |
|---|---|
| `%USERPROFILE%\.aws\credentials` | Long-term keys (untouched) and refreshed MFA session keys. |
| `%USERPROFILE%\.aws\credentials.deactivated` | History of deactivated/rotated keys (backup). |
| `%LOCALAPPDATA%\AWSMFALogin\settings.json` | App preferences. |
| `%LOCALAPPDATA%\AWSMFALogin\logs\aws_mfa_YYYYMMDD.log` | Daily activity log (no secrets). |
| `HKCU\Software\Microsoft\Windows\CurrentVersion\Run\AWSMFALogin` | Set/cleared by **Open at Login**. |

## Security notes

- Uses only per-user `~/.aws` and `%LOCALAPPDATA%` paths; no administrator elevation (`asInvoker`).
- Long-term keys are used for STS/IAM during sign-in and discovery; they are never logged.
- **Open AWS Console** does not pass credentials — only opens the public sign-in URL.
- `credentials.deactivated` may contain old secrets after rotation; treat like a password vault.
- The Inno Setup uninstaller removes `%LOCALAPPDATA%\AWSMFALogin\` (settings + logs) but not `~/.aws`.
