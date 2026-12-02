# AWS MFA Authentication Manager

Manage MFA-backed AWS sessions across multiple profiles. This repository includes:

- **Python CLI** (`aws_mfa_login.py`) — macOS, Linux, and Windows
- **macOS menu bar app** (Swift) — [`macos/AWSMFALogin/`](macos/AWSMFALogin/)
- **Windows tray app** (WPF / .NET 8) — [`windows/AWSMFALogin/`](windows/AWSMFALogin/)
- **Linux GNOME extension** (GNOME Shell 46–51 + GTK4/Libadwaita) — [`linux/`](linux/)

See **[Desktop apps (macOS, Windows & Linux GNOME)](#desktop-apps-macos-windows--linux-gnome)** for tray/top-bar features, settings, and AWS API behavior. The general installation and command-reference sections below apply primarily to the **CLI** unless noted.

## Download the latest release

**[Download AWS MFA Login for macOS, Windows, or Linux](https://github.com/yadox666/aws_mfa_login/releases/latest)**

Choose the archive for your platform:

- `macos-arm64` — Apple Silicon Macs
- `macos-x86_64` — Intel Macs
- `win-x64` — Windows 10/11 x64
- `gnome-shell-46-51` — Linux with GNOME Shell 46 through 51

The release also includes `SHA256SUMS` so downloads can be verified before
installation.

## Features

Features shared by all four interfaces unless noted.

### Core (CLI + macOS + Windows + Linux GNOME)

- 🔐 **Multi-profile support** — sign in to one, several, or all profiles at once
- ⏱️ **Session tracking** — skips profiles that already have a valid, unexpired MFA session
- 📁 **Profile naming convention** — long-term keys in `{profile}-long-term`, MFA session in `{profile}`
- 🔑 **Key age monitoring** — shows access key age, warns when rotation threshold is near (default 365 days)
- 🔄 **Key rotation** — creates a new key, updates credentials, deactivates the old key, backs it up to `credentials.deactivated`
- 🗑️ **Extra key cleanup** — policy for extra IAM keys: ask / deactivate / delete (unified with rotation flow)
- 👤 **Identity display** — shows IAM username and account ID after successful login
- 📝 **Logging** — daily log files, no secrets written (CLI: `output/`; apps: platform app-support path)

### Desktop apps only (macOS + Windows + Linux GNOME)

- 🟢 **Live session status** — per-account icons: active (✓), inactive (○), expired (⚠)
- 🔍 **MFA auto-discovery** — calls `iam:ListMFADevices` when `aws_mfa_device` is missing; TOTP-only (virtual / hardware OTP); U2F and WebAuthn rejected with a clear message; discovered ARN cached
- 🖊️ **Profile management** — macOS and Windows can create/open the credentials file; Linux provides a structured profile editor for adding, updating, pasting, and deleting profiles
- 🔔 **OS notifications** — expiring / expired sessions and rotation warnings; click to trigger sign-in
- ⏰ **Auto sign-in on expire** — optional: opens the MFA panel the moment a session expires
- 🌐 **Open AWS Console** — browser deep-link to `https://<accountId>.signin.aws.amazon.com/console` (no credentials in URL)
- 🔁 **Runs at login** — macOS Login Items, Windows `Run` key, or an enabled GNOME extension
- 🪟 **Main window (macOS)** — opening the app from Finder, Spotlight, or Launchpad shows a window with the same profiles, sign-in actions, and settings. Use it when the menu bar is too full for the icon. A login-item start leaves the window closed.
- 🐧 **Standalone GNOME window** — open **AWS MFA Login** from the Applications overview; closing the window leaves the top-bar extension running
- 🛡️ **Single instance** — a new launch replaces any older running instance

### Python CLI only

- 🎨 **Color-coded output** — clear status indicators in the terminal
- 🐛 **Debug mode** — verbose output with `--debug`

## CLI requirements

- Python 3.7+
- macOS, Linux, or Windows
- boto3

## macOS menu bar app (Swift)

Native menu bar utility under [`macos/AWSMFALogin/`](macos/AWSMFALogin/) — same profile layout and STS session model as the CLI. Feature list: **[Desktop apps](#desktop-apps-macos-windows--linux-gnome)**. Logs: `~/Library/Application Support/AWSMFALogin/logs/` (no secrets).

Opening the app (Finder, Spotlight, Launchpad, or `open`) shows a **window** with the profile list, sign-in actions, Profile Editor, and Settings. Closing the window leaves the app running. The menu bar menu includes **Show Window**. A start from **Open at Login** stays in the menu bar with the window closed.

**Requirements:** macOS 14+, Swift toolchain or Xcode (SPM resolves [Soto](https://github.com/soto-project/soto) for STS/IAM).

```bash
cd macos/AWSMFALogin
swift build -c release
# Run the bare executable:
open .build/release/AWSMFALogin   # or: swift run -c release AWSMFALogin
```

### `.app` bundle (icon + Finder-ready)

From [`macos/AWSMFALogin/scripts/make-app-bundle.sh`](macos/AWSMFALogin/scripts/make-app-bundle.sh):

```bash
cd macos/AWSMFALogin
./scripts/make-app-bundle.sh
open "dist/AWS-MFA-Login.app"
```

This builds **`dist/AWS-MFA-Login.app`** with **`AppResources/Info.plist`**, **`AppIcon.icns`** (generated from **`AppResources/AppIconSource.png`** via `sips`/`iconutil`), **`LSUIElement`** (menu bar only — no Dock tile when running), and an **adhoc `codesign -`** so Gatekeeper is less likely to block casual local testing. First launch may still require **System Settings → Privacy & Security → Open Anyway** if macOS flags an unrecognized developer. To use a different on-disk name (including spaces), run **`APP_NAME='My Custom Name' ./scripts/make-app-bundle.sh`** — the script appends **`.app`** automatically.

#### Target architecture (Apple Silicon, Intel, or universal)

`swift build` compiles for the **host** architecture by default, so a build made on
Apple Silicon is **arm64-only** and will **not launch on an Intel Mac**. Use the **`ARCH`**
variable to control this (supported by both `make-app-bundle.sh` and `make-installer-pkg.sh`):

```bash
cd macos/AWSMFALogin
ARCH=x86_64    ./scripts/make-app-bundle.sh   # → dist/AWS-MFA-Login-Intel.app      (legacy Intel)
ARCH=universal ./scripts/make-app-bundle.sh   # → dist/AWS-MFA-Login-Universal.app  (Intel + Apple Silicon)
./scripts/make-app-bundle.sh                  # → dist/AWS-MFA-Login.app            (host arch, default)
```

| `ARCH` | Output bundle | Runs on |
|---|---|---|
| *(unset)* / `native` / `arm64` | `AWS-MFA-Login.app` | Host arch (Apple Silicon if built there) |
| `x86_64` | `AWS-MFA-Login-Intel.app` | **Intel Macs** (2018–2020 models on **macOS 14 Sonoma or later**) |
| `universal` | `AWS-MFA-Login-Universal.app` | Both Intel and Apple Silicon (Sonoma+) |

The arch suffix keeps the artifacts side-by-side in `dist/` so a "legacy" Intel build never
clobbers the default one. All builds keep the **macOS 14 (Sonoma)** minimum from
`Package.swift` / `LSMinimumSystemVersion`, so Intel Macs too old for Sonoma are still out of
scope. `ARCH` works the same way for the `.pkg` installer (`ARCH=x86_64 ./scripts/make-installer-pkg.sh` → `dist/AWS-MFA-Login-Intel.pkg`).

#### Release zips (both architectures at once)

To produce ready-to-distribute archives for **both** Apple Silicon and Intel in one shot, use
[`scripts/make-release-zips.sh`](macos/AWSMFALogin/scripts/make-release-zips.sh):

```bash
cd macos/AWSMFALogin
./scripts/make-release-zips.sh
```

This builds the **arm64** and **x86_64** bundles and writes one `.zip` per architecture into
`dist/`, with the **version**, **OS**, and **architecture** baked into each filename:

```
dist/AWS-MFA-Login-1.8.0-macos-arm64.zip    (Apple Silicon)
dist/AWS-MFA-Login-1.8.0-macos-x86_64.zip   (Intel — 2018–2020 Macs on Sonoma+)
```

Both archives contain a clean inner **`AWS-MFA-Login.app`** (no arch suffix) so users always see
the same app name. The version is read from the repo-root **`VERSION`** file. Archives are created
with `ditto -c -k --keepParent`, which preserves the bundle’s symlinks and code signature
(unlike a plain `zip`). Override the set of architectures with `ARCHES="arm64"` (or `"x86_64"`),
or the inner app name with `APP_NAME=...`.

Use **Sign in to all profiles…** when you want the same “skip” behavior as `aws_mfa_login.py --all`.

### Installer `.pkg` (Applications + bundled README)

From [`macos/AWSMFALogin/scripts/make-installer-pkg.sh`](macos/AWSMFALogin/scripts/make-installer-pkg.sh):

```bash
cd macos/AWSMFALogin
./scripts/make-installer-pkg.sh
```

This runs **`make-app-bundle.sh`**, copies the repo **`README.md`** and an **`INSTALL_NOTE.txt`** into **`AWS-MFA-Login.app/Contents/Resources/`**, re-signs the bundle (adhoc), and writes **`dist/AWS-MFA-Login.pkg`**. Double-click the **`.pkg`** and enter an administrator password to install the app into **`/Applications`** — you do **not** need to drag the app there yourself. After install, open **Applications → AWS-MFA-Login**; the note also explains that the app lives in the **menu bar** (key icon). Override the bundle name with **`APP_NAME='MyName'`** if needed (same as `make-app-bundle.sh`).

## Windows tray app (.NET 8 / WPF)

Native tray utility under [`windows/AWSMFALogin/`](windows/AWSMFALogin/) — parity with the macOS app. More detail: **[Desktop apps](#desktop-apps-macos-windows--linux-gnome)** and [`windows/AWSMFALogin/README.md`](windows/AWSMFALogin/README.md). Logs: `%LOCALAPPDATA%\AWSMFALogin\logs\`. Preferences: `%LOCALAPPDATA%\AWSMFALogin\settings.json`.

**Requirements:** Windows 10/11 (x64), [.NET 8 SDK](https://dotnet.microsoft.com/download/dotnet/8.0) to build, and PowerShell 7+ (`pwsh`). End users do **not** need .NET installed because the build is published self-contained. Optional: [Inno Setup 6](https://jrsoftware.org/isinfo.php) (`winget install JRSoftware.InnoSetup`) for the installer.

```powershell
cd windows\AWSMFALogin
dotnet restore
dotnet build -c Release
# Or run during development:
dotnet run -c Release
```

### Self-contained `.exe` (single file, no .NET dependency)

From [`windows/AWSMFALogin/scripts/build-app.ps1`](windows/AWSMFALogin/scripts/build-app.ps1):

```powershell
cd windows\AWSMFALogin
pwsh -File scripts\build-app.ps1
```

This produces **`dist\AWSMFALogin.exe`** — a single, self-contained executable that bundles the .NET runtime. The script also generates **`AppResources\AppIcon.ico`** from the bundled **`AppResources\AppIconSource.png`** using PowerShell + `System.Drawing.Common` so no external image tools are required. Double-click the EXE to launch; the app lives in the **system tray** (key icon near the clock) and there is no taskbar window.

Use **Sign in to all profiles…** when you want the same "skip" behavior as `aws_mfa_login.py --all`.

### Installer `.exe` (Inno Setup, per-user, no admin)

From [`windows/AWSMFALogin/scripts/make-installer.ps1`](windows/AWSMFALogin/scripts/make-installer.ps1):

```powershell
cd windows\AWSMFALogin
pwsh -File scripts\make-installer.ps1
```

This runs **`build-app.ps1`**, then compiles **`installer\AWSMFALogin.iss`** with Inno Setup to produce **`dist\AWSMFALogin-Setup.exe`**. The installer **does not require administrator rights** — it installs into `%LOCALAPPDATA%\Programs\AWSMFALogin\` (per-user). It bundles this **`README.md`** as a side-car file and offers an optional install task to enable **Open at Login** by writing to `HKCU\Software\Microsoft\Windows\CurrentVersion\Run`. The uninstaller cleans up `%LOCALAPPDATA%\AWSMFALogin\` (settings + logs) but leaves your `~/.aws` files alone.

## Linux GNOME extension (GNOME Shell 46–51)

The native Linux interface under [`linux/`](linux/) mirrors the macOS top-bar menu
and standalone profiles window using the GNOME Shell ESM framework,
GTK4, and Libadwaita. It has no boto3 or AWS CLI runtime dependency: the bundled
standard-library Python helper signs STS and IAM requests directly with AWS
Signature Version 4.

**Requirements:** GNOME Shell 46 through 51 (including Debian 13 with Shell 48),
Python 3, GTK 4, Libadwaita 1.4 or newer, and Python GObject bindings. Wayland and
X11 are supported.

The installer can install missing dependencies with `apt`, `dnf`, or `pacman`.
For manual installation:

```bash
# Ubuntu / Debian
sudo apt install python3-gi gir1.2-gtk-4.0 gir1.2-adw-1

# Fedora
sudo dnf install python3-gobject gtk4 libadwaita

# Arch
sudo pacman -S python-gobject gtk4 libadwaita
```

Run the installer as the desktop user, without `sudo` (it requests `sudo` itself
only if system packages are missing):

```bash
cd linux
./install.sh
```

The installer adds or updates the per-user top-bar extension, enables it, and
creates an **AWS MFA Login** launcher in the Applications overview. It supports
`--check`, `--force`, `--no-deps`, and `--uninstall`. See
[`linux/README.md`](linux/README.md) for distribution dependencies, packaging,
testing, architecture, and security notes.

On Wayland, log out and back in after installation or update. GNOME Shell may
otherwise retain the previous extension metadata and continue to show **Out of
date**. After login, verify it with:

```bash
gnome-extensions info aws-mfa-login@local
```

The top-bar key shows the number of active sessions. Its menu provides per-profile
status, sign-in, forced renewal, sign-in-all, Profile Editor, Settings, and AWS
Console actions. Green icons indicate authenticated profiles; red icons indicate
profiles that need authentication. The same actions are available from the
standalone window. Closing that window does not disable the extension.

Build a versioned GNOME Shell 46–51 archive with:

```bash
cd linux
./build-extension.sh
```

Output: `linux/dist/AWS-MFA-Login-<version>-gnome-shell-46-51.zip`.

### Bumping the marketing version

The repo has a **single source of truth** for the marketing version: the **`VERSION`** file at the repo root (e.g. `1.6.6`). All build paths read it automatically:

- macOS — `make-app-bundle.sh` stamps **`CFBundleShortVersionString`** in `Info.plist` from `VERSION` before building. The build counter (`CFBundleVersion`) keeps auto-incrementing per build.
- Windows .NET — `windows/AWSMFALogin/Directory.Build.props` reads `VERSION` and sets `Version`, `FileVersion`, `AssemblyVersion` (`.0`-suffixed where required).
- Inno Setup installer — `installer/AWSMFALogin.iss` reads `VERSION` via the Inno preprocessor (`FileOpen` / `FileRead`) and uses it for `AppVersion`, `VersionInfoVersion`, and `OutputBaseFilename`.
- GNOME — `linux/build-extension.sh` includes `VERSION` in the extension archive filename.

To cut a new release, edit **`VERSION`**, commit, and run the platform-specific build script. The desktop binaries, installers, and GNOME archive will pick up the new value with no further edits.

## Desktop apps (macOS, Windows & Linux GNOME)

The three desktop interfaces share the same session model. They read and write `~/.aws/credentials` and `~/.aws/config` (Windows: `%USERPROFILE%\.aws\`), use the **`{profile}-long-term`** / **`{profile}`** naming convention, and keep long-term keys unchanged while refreshing MFA session profiles via **`sts:GetSessionToken`**.

### Menu and session status

- **Tray / menu bar / GNOME top-bar icon** — click to open the menu; credentials are re-read regularly and after relevant actions.
- **Main window (macOS)** — same profiles, status, sign-in, Profile Editor, and settings as the menu. Shown when you open the app. **Show Window** in the menu opens it too. Closing the window leaves the app running. A login-item start keeps the window closed.
- **Main window (Linux GNOME)** — launch it from the Applications overview or **Show Window** in the top-bar menu. Closing it leaves the extension running.
- **Status icons** per account — active session (✓), no session (○), expired session (⚠).
- **Per-account submenu** — IAM user, account ID, access key age, and rotation warnings when metadata is available.
- **Sign in** — enabled only when a new session is needed; disabled for already-active sessions.
- **Force new session…** — refreshes temporary credentials before their normal expiration when the platform exposes the action.
- **Close session…** — removes only the selected profile's temporary MFA credentials after confirmation; long-term credentials and AWS configuration are preserved.
- **Sign in to all profiles…** — same skip-on-valid-session behavior as `aws_mfa_login.py --all`.
- **Open AWS Console…** — opens `https://<accountId>.signin.aws.amazon.com/console` in the default browser. No STS federation, no temporary credentials in the URL; the user signs in manually. Account ID comes from cached metadata or the MFA device ARN.
- If **`~/.aws/credentials` is missing**, the menu shows a setup hint and **How to setup credentials** (Settings).

### MFA sign-in flow

- Compact MFA window with **profile name**, **account ID** (from MFA ARN), 6-digit entry, and focus in the code field on open.
- The MFA prompt is modal to its desktop app; macOS and Windows also bring an existing prompt forward when the tray/menu action is invoked again.
- **TOTP only** — virtual MFA (`arn:aws:iam::…:mfa/…`) and compatible hardware OTP. U2F, WebAuthn, and SMS devices are filtered out of auto-discovery and rejected if pasted manually.
- **MFA device auto-discovery** — when `aws_mfa_device` / `mfa_serial` is not set, the app calls **`iam:ListMFADevices`** with long-term keys, picks the only TOTP device, or shows a picker if several exist. The chosen ARN is cached as **`aws_mfa_device`** in the long-term profile section. If the API returns no devices, sign-in fails with a clear message to enable MFA in the console. If IAM denies listing, the user is prompted to paste the TOTP ARN once (then cached).
- **Sign-in success** — OS notification toast (not the first menu row).
- Placeholder credentials (`AKIA_KEY_HERE`, etc.) block sign-in until replaced through the credentials editor or Linux **Profile Editor**.

### Settings (gear / Settings submenu)

| Setting | Default | Notes |
|---|---|---|
| Open at Login | **on after first launch** (macOS Login Item / Windows `Run` key); automatic while the GNOME extension is enabled | Disable the GNOME extension to stop it loading with the Shell session |
| MFA session duration | 12 h | 15 min – **129,000 s** (~35.8 h) |
| Access key max age | 365 days | 1 – 365 |
| Rotation warning window | 30 days | How early to warn before max age |
| Extra IAM keys | Ask each time | Ask / Deactivate / Delete (also applies to the key replaced during rotation) |
| Notifications → Enable expiry banners | on | OS toasts for expiring / expired sessions and rotation |
| Notify before expiration | 15 min | 5 / 10 / 15 / 30 / 60 minutes |
| Auto sign-in when session expires | off | Opens MFA panel when a session expires (throttled if user cancels) |
| Edit credentials / Profile Editor | — | macOS and Windows open the credentials file; Linux provides structured add, update, paste, and delete actions |
| How to setup credentials | — | In-app help for `~/.aws` layout |
| About | — | Marketing version from repo **`VERSION`** file; macOS also shows auto-incrementing build number |

macOS: **Send test notification** under Notifications. **Open logs folder** in Settings. Linux settings are stored under `~/.config/com.github.yadox666.AWSMFALogin/`.

### Background behavior and AWS API usage

- **Every 60 seconds** — re-reads `~/.aws/credentials` locally for session expiry, notification triggers, and menu state. **No AWS calls** on this timer.
- **On user action** (menu open, app activate, after sign-in) — may refresh metadata (**`sts:GetCallerIdentity`**, **`iam:ListAccessKeys`**) with a **60 s throttle** per profile.
- **During sign-in** — STS + IAM as needed (session token, optional rotation, extra keys, MFA discovery).
- **Single instance** — subsequent launches route actions to the existing desktop-app process.
- Short-lived messages (e.g. console opened) use **OS notifications**, not the top menu row.

### macOS distribution notes

Adhoc **`codesign`** in `make-app-bundle.sh` is for local testing. For wider distribution without Gatekeeper warnings, use a **Developer ID** certificate, **notarization** (`notarytool`), and **stapling** — see Apple’s notarization docs. Users may still need **System Settings → Privacy & Security → Open Anyway** for unsigned builds.

## Installation

### Quick Install

```bash
# Clone or download the script
curl -O https://raw.githubusercontent.com/yadox666/aws_mfa_login/main/aws_mfa_login.py

# Install dependencies
pip3 install -r requirements.txt

# Make executable
chmod +x aws_mfa_login.py

# Optional: Move to PATH for global access
sudo mv aws_mfa_login.py /usr/local/bin/aws-mfa
```

### From Source

```bash
git clone https://github.com/yadox666/aws_mfa_login.git
cd aws_mfa_login
pip3 install -r requirements.txt
chmod +x aws_mfa_login.py
```

## Getting Started (For New Users)

If you're new to AWS CLI, follow these steps to set up your credentials and MFA.

### Step 1: Create AWS Access Keys

1. Log in to the [AWS Console](https://console.aws.amazon.com/)
2. Click your username in the top-right corner → **Security credentials**
3. Scroll to **Access keys** section
4. Click **Create access key**
5. Select **Command Line Interface (CLI)** as the use case
6. Check the confirmation box and click **Next**
7. (Optional) Add a description tag
8. Click **Create access key**
9. **Important**: Copy both the **Access key ID** and **Secret access key** - the secret is only shown once!

### Step 2: Create the Credentials File

Create the AWS credentials file on your system:

**macOS/Linux:**
```bash
mkdir -p ~/.aws
touch ~/.aws/credentials
chmod 600 ~/.aws/credentials
```

**Windows (PowerShell):**
```powershell
New-Item -ItemType Directory -Force -Path "$env:USERPROFILE\.aws"
New-Item -ItemType File -Force -Path "$env:USERPROFILE\.aws\credentials"
```

Edit the file and add your credentials:

```ini
[default-long-term]
aws_access_key_id = AKIAIOSFODNN7EXAMPLE
aws_secret_access_key = wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY
```

Or use the AWS CLI to configure:
```bash
aws configure --profile default-long-term
```

### Step 3: Find Your MFA ARN

1. Log in to the [AWS Console](https://console.aws.amazon.com/)
2. Click your username in the top-right corner → **Security credentials**
3. Scroll to **Multi-factor authentication (MFA)** section
4. Your MFA device ARN looks like: `arn:aws:iam::123456789012:mfa/your-username`
5. Copy this ARN

> **Don't have MFA set up?** Click **Assign MFA device** and follow the prompts to set up an authenticator app.

### Step 4: Add MFA ARN

You should add the MFA ARN to the **credentials file**.

**Add to credentials file**:

```ini
# ~/.aws/credentials
[default-long-term]
aws_access_key_id = AKIAIOSFODNN7EXAMPLE
aws_secret_access_key = wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY
mfa_serial = arn:aws:iam::123456789012:mfa/your-username
```

```ini
[default-long-term]
region = us-east-1
mfa_serial = arn:aws:iam::123456789012:mfa/your-username

[profile prod-long-term]
region = us-west-2
mfa_serial = arn:aws:iam::123456789012:mfa/your-username
```

> **Note**: For non-default profiles in the config file, use `[profile name]` format.

### Step 5: Test It

```bash
# List your profiles (shows 'default' not 'default-long-term')
python aws_mfa_login.py --list

# Authenticate (use short name 'default', not 'default-long-term')
python aws_mfa_login.py --profile default
```

---

## Configuration

### AWS Credentials File

The script reads your `~/.aws/credentials` file and identifies long-term credential profiles (those with `aws_access_key_id` and `aws_secret_access_key` but without `aws_session_token`).

You can also include the `mfa_serial` directly in the credentials file:

```ini
# ~/.aws/credentials

[default-long-term]
aws_access_key_id = AKIAIOSFODNN7EXAMPLE
aws_secret_access_key = wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY
mfa_serial = arn:aws:iam::123456789012:mfa/username

[prod-long-term]
aws_access_key_id = AKIAI44QH8DHBEXAMPLE
aws_secret_access_key = je7MtGbClwBF/2Zp9Utk/h3yCo8nvbEXAMPLEKEY
mfa_serial = arn:aws:iam::123456789012:mfa/prod-user

[dev-long-term]
aws_access_key_id = AKIAIOSFODNN7EXAMPLE
aws_secret_access_key = wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY
mfa_serial = arn:aws:iam::987654321098:mfa/dev-user
```

### MFA Serial Configuration

Supported field names (CLI and desktop apps):

- `mfa_serial` — standard name
- `aws_mfa_device` — preferred for desktop apps (auto-discovery writes here)

**Python CLI** — looks in local files only (`~/.aws/config` first, then `~/.aws/credentials`). If not found, you are prompted manually. The CLI does **not** call AWS before MFA, to avoid CloudTrail events with long-term keys.

**Desktop apps (macOS / Windows / Linux GNOME)** — same file lookup first. If the ARN is missing, they call **`iam:ListMFADevices`** (when permitted), cache the TOTP device as `aws_mfa_device`, or prompt once for a manual TOTP ARN when discovery fails. If AWS successfully reports no devices, the app directs the user to register one first. Only TOTP-compatible devices are accepted. See **[Desktop apps](#desktop-apps-macos-windows--linux-gnome)**.

### Access Key Rotation Reminder

After successful authentication, the script displays your access key age and warns when rotation is needed:

```
✓ Authentication successful! (use profile: prod)
ℹ User: your-username | Account: 123456789012
ℹ Access key age: 245 days
```

Warning starts **30 days before expiration**:

```
⚠ Access key age: 340 days - KEY ROTATION RECOMMENDED (expires in 25 days)
```

If the key has **exceeded the threshold**:

```
⚠ Access key age: 412 days - KEY ROTATION REQUIRED (exceeded 365 days)
```

### Automatic Key Rotation

When a key is expired or expiring soon, the script offers to automatically rotate it:

```
⚠ Access key age: 412 days - KEY ROTATION REQUIRED (exceeded 365 days)

═══════════════════════════════════════════════════════════
  KEY ROTATION AVAILABLE
═══════════════════════════════════════════════════════════

  Profile: prod
  Current key: AKIAIOSFODNN7EXAMPLE
  Key age: 412 days (limit: 365 days)

  This will:
    1. Create a new access key
    2. Update ~/.aws/credentials with the new key
    3. Deactivate the old key
    4. Backup the old key to ~/.aws/credentials.deactivated

  Do you want to rotate this key? (yes/no): yes

ℹ Creating new access key...
✓ New access key created: AKIAI44QH8DHBEXAMPLE
ℹ Backing up old key to credentials.deactivated...
✓ Old key backed up to /Users/you/.aws/credentials.deactivated
ℹ Updating credentials file with new key...
✓ Credentials file updated for profile 'prod'
ℹ Deactivating old access key...
✓ Old key AKIAIOSFODNN7EXAMPLE has been deactivated

✓ Key rotation complete for 'prod'!
ℹ New key: AKIAI44QH8DHBEXAMPLE
ℹ Old key: AKIAIOSFODNN7EXAMPLE (deactivated, backed up)
```

**What happens during rotation:**

1. **New key created** - A new access key is generated via IAM
2. **Credentials updated** - `~/.aws/credentials` is updated with the new key (MFA serial preserved)
3. **Old key deactivated** - The previous key is set to Inactive status (not deleted)
4. **Backup created** - The old credentials are saved to `~/.aws/credentials.deactivated` with:
   - Timestamped section name for history tracking
   - Original profile name and deactivation timestamp
   - File permissions set to 600 (owner read/write only)

**Example backup file** (`~/.aws/credentials.deactivated`):

```ini
[prod-long-term_deactivated_20251219_143052]
aws_access_key_id = AKIAIOSFODNN7EXAMPLE
aws_secret_access_key = wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY
deactivated_at = 2025-12-19 14:30:52 UTC
original_profile = prod-long-term
```

**Note:** The old key is only deactivated, not deleted. This allows you to:
- Revert if something goes wrong (reactivate via AWS Console)
- Have a recovery option if the new key has issues
- Permanently delete old keys at your convenience

**Multiple keys warning** - If more than one access key exists, the script offers to manage them:

```
⚠ Multiple access keys detected! Only ONE key should be active.
⚠ Current key in use: AKIAIOSFODNN7EXAMPLE
⚠   → Extra key: AKIAI44QH8DHBEXAMPLE (Status: Active)

⚠ Do you want to manage key AKIAI44QH8DHBEXAMPLE?
  Type 'deactivate' to deactivate the key
  Type 'delete' to permanently delete the key
  Press Enter to skip
  Your choice: delete
⚠ WARNING: This will PERMANENTLY delete key AKIAI44QH8DHBEXAMPLE!
  Type 'delete' again to confirm: delete
✓ Key AKIAI44QH8DHBEXAMPLE has been deleted.
```

**Configure the thresholds** via environment variables:

```bash
# Key expiration threshold (default: 365 days)
export AWS_KEY_EXPIRATION_DAYS=180

# Warning threshold - days before expiration to start warning (default: 30 days)
export AWS_KEY_WARNING_DAYS=30
```

### Security Warnings Explained

The script provides several security warnings to help you maintain AWS security best practices:

#### 🔄 Key Rotation Warnings

| Warning | Meaning |
|---------|---------|
| `ℹ Access key age: X days` | Informational - key is within acceptable age |
| `⚠ KEY ROTATION RECOMMENDED (expires in X days)` | Key will exceed threshold in 30 days or less |
| `⚠ KEY ROTATION REQUIRED (exceeded X days)` | Key has exceeded the configured threshold |

**Why rotate access keys?**

- **Limit exposure window**: If a key is compromised, regular rotation limits how long an attacker can use it
- **Compliance requirements**: Many security frameworks (SOC 2, PCI-DSS, HIPAA) require periodic credential rotation
- **Reduce risk from forgotten keys**: Old keys may have been shared, stored insecurely, or forgotten in old systems
- **AWS best practice**: AWS recommends rotating keys every 90 days for sensitive environments

**How to rotate:**

**Option 1: Automatic (recommended)** - Use this tool's built-in rotation feature:
- When a key is expired/expiring, the tool will offer to rotate it automatically
- This creates a new key, updates credentials, deactivates the old key, and creates a backup

**Option 2: Manual** - Rotate via AWS Console:
1. Create a new access key in AWS Console → IAM → Users → Security credentials
2. Update your `~/.aws/credentials` file with the new key
3. Test that the new key works
4. Delete the old key from AWS Console

#### 🔑 Multiple Keys Warning

```
⚠ Multiple access keys detected! Only ONE key should be active.
⚠ Current key in use: AKIAIOSFODNN7EXAMPLE
⚠   → Extra key: AKIAI44QH8DHBEXAMPLE (Status: Active)

⚠ Do you want to manage key AKIAI44QH8DHBEXAMPLE?
  Type 'deactivate' to deactivate the key
  Type 'delete' to permanently delete the key
  Press Enter to skip
```

The script interactively offers to **deactivate** or **delete** extra keys. Both actions require typing the command twice for confirmation.

**Why only one key?**

- **Simplified management**: One key is easier to track, rotate, and audit
- **Clear accountability**: Multiple keys make it harder to determine which key is used where
- **Reduced attack surface**: Each additional key is another potential point of compromise
- **Easier incident response**: If a breach occurs, you know exactly which key to revoke
- **AWS allows maximum 2 keys**: The limit exists only to facilitate rotation, not for parallel use

**When are two keys acceptable?**
Only temporarily during key rotation:
1. Create new key (now you have 2)
2. Update all systems to use new key
3. Verify everything works
4. Delete old key (back to 1)

#### 🛡️ Why MFA Matters

This tool exists because MFA (Multi-Factor Authentication) significantly improves security:

- **Defense in depth**: Even if your access key is stolen, attackers can't use it without your MFA device
- **Session-based access**: MFA sessions expire (default 12 hours), limiting the window of access
- **Compliance**: Many organizations require MFA for all AWS access
- **AWS recommendation**: AWS strongly recommends MFA for all IAM users, especially those with console access

## Usage

### List All Profiles

View all available profiles and their current MFA session status:

```bash
./aws_mfa_login.py --list
# or
./aws_mfa_login.py -l
```

Output:
```
Available Profiles:
--------------------------------------------------
  • default [Never logged in]
  • dev [MFA Valid: 8h 42m remaining]
  • prod [MFA session expired]
  • staging [Never logged in]
```

### Authenticate Single Profile

```bash
./aws_mfa_login.py --profile prod
# or
./aws_mfa_login.py -p prod
```

### Authenticate Multiple Profiles

```bash
./aws_mfa_login.py --profile dev,prod,staging
# or
./aws_mfa_login.py -p dev,prod,staging
```

### Authenticate All Profiles

```bash
./aws_mfa_login.py --all
# or
./aws_mfa_login.py -a
```

### Force Re-authentication

Re-authenticate even if sessions are still valid:

```bash
./aws_mfa_login.py --all --force
# or
./aws_mfa_login.py -a -f
```

### Custom Session Duration

Set session duration in seconds (default: 43200 = 12 hours):

```bash
# 1 hour session
./aws_mfa_login.py --profile prod --duration 3600

# 24 hour session (if allowed by IAM policy)
./aws_mfa_login.py --profile prod --duration 86400
```

### Quiet Mode

Minimal output:

```bash
./aws_mfa_login.py --all --quiet
```

### Debug Mode

Enable verbose logging to console and log file for troubleshooting:

```bash
./aws_mfa_login.py --profile prod --debug
```

## Logging

All operations are logged to the `output/` directory with daily log files (`aws_mfa_YYYYMMDD.log`).

- **Normal mode**: Logs INFO level and above to file only
- **Debug mode** (`--debug`): Logs DEBUG level to both console and file

View recent logs:

```bash
cat output/aws_mfa_$(date +%Y%m%d).log
```

## Command Reference

```
usage: aws_mfa_login.py [-h] [-p PROFILE | -a | -l] [-f] [-d DURATION] [-q] [--debug]

AWS MFA Authentication Manager - Authenticate AWS profiles with MFA tokens

optional arguments:
  -h, --help            show this help message and exit
  -p, --profile PROFILE Profile name(s) to authenticate (comma-separated)
  -a, --all             Authenticate all long-term credential profiles
  -l, --list            List all profiles and their MFA status
  -f, --force           Force re-authentication even if session is still valid
  -d, --duration DURATION
                        Session duration in seconds (default: 43200)
  -q, --quiet           Minimal output
  --debug               Enable debug mode with verbose logging

Examples:
  aws_mfa_login.py --list                    List all profiles and their MFA status
  aws_mfa_login.py --profile prod            Authenticate single profile
  aws_mfa_login.py --profile dev,prod        Authenticate multiple profiles
  aws_mfa_login.py --all                     Authenticate all long-term profiles
  aws_mfa_login.py --all --force             Force re-authentication even if valid
  aws_mfa_login.py --profile prod --duration 3600  1-hour session
  aws_mfa_login.py --profile prod --debug    Authenticate with debug output
```

## How It Works

1. **Discovery**: Scans `~/.aws/credentials` for profiles ending with `-long-term`
2. **Display**: Shows profiles without the `-long-term` suffix for cleaner output
3. **Validation**: Checks if existing MFA sessions are still valid (uses local expiration timestamp)
4. **MFA Lookup**: Reads MFA device ARN from local config/credentials files only (no AWS API calls)
5. **Authentication**: Prompts for MFA token and calls `sts:GetSessionToken`
6. **Storage**: Saves temporary credentials under the short profile name (e.g., `[prod]`)
7. **Post-auth checks**: Displays user info, key age, offers key rotation if needed, and manages extra keys (using MFA session)

### Profile Naming Convention

The script uses a clear naming convention to separate long-term credentials from temporary MFA sessions:

| In Credentials File | Displayed As | MFA Session Created |
|---------------------|--------------|---------------------|
| `[default-long-term]` | `default` | `[default]` |
| `[prod-long-term]` | `prod` | `[prod]` |
| `[dev-long-term]` | `dev` | `[dev]` |

**How it works:**
1. Store your long-term AWS credentials in profiles ending with `-long-term`
2. The script displays and accepts the short name (without `-long-term`)
3. MFA temporary credentials are saved under the short name

This keeps your credentials file organized:
- `[prod-long-term]` - Your permanent IAM access keys (never expires)
- `[prod]` - Temporary MFA session credentials (expires after session duration)

### Using MFA Profiles

After authentication, use the short profile name (without `-long-term`) in your commands:

```bash
# AWS CLI - verify identity (works for any user)
aws sts get-caller-identity --profile prod

# Environment variable
export AWS_PROFILE=prod

# Boto3 Python
session = boto3.Session(profile_name='prod')
```

## Example Session

```
╔═══════════════════════════════════════════════════════════╗
║           AWS MFA Authentication Manager                  ║
║            macOS · Linux · Windows                        ║
╚═══════════════════════════════════════════════════════════╝

ℹ Found 3 profile(s) to authenticate

============================================================
Profile: default
============================================================
Enter MFA token for default: 123456
ℹ Requesting session token for 12 hours, 0 minutes...
✓ Authentication successful! (use profile: default)
ℹ User: admin | Account: 111111111111
ℹ Access key age: 87 days

============================================================
Profile: dev
============================================================
✓ Session still valid for 8h 42m

============================================================
Profile: prod
============================================================
Enter MFA token for prod: 654321
ℹ Requesting session token for 12 hours, 0 minutes...
✓ Authentication successful! (use profile: prod)
ℹ User: prod-user | Account: 222222222222
⚠ Access key age: 350 days - KEY ROTATION RECOMMENDED (expires in 15 days)
```

## Troubleshooting

### "No MFA device found for profile"

**CLI** — couldn't find the MFA ARN in config files. Add `mfa_serial` or `aws_mfa_device`, or enter it when prompted.

**Desktop apps** — possible causes:

1. **No MFA registered** — `ListMFADevices` returned empty. Enable a TOTP MFA device in IAM (Security credentials → MFA → Authenticator app).
2. **Only U2F / WebAuthn / SMS** — add a virtual TOTP MFA; security keys cannot be used for `sts:GetSessionToken` token codes.
3. **List denied** — paste the TOTP ARN once when prompted; it is cached as `aws_mfa_device`.
4. **Placeholder credentials** — replace template values via **Settings → Edit credentials file**.

Example:

```ini
# In ~/.aws/credentials
[myprofile-long-term]
aws_access_key_id = AKIA...
aws_secret_access_key = ...
aws_mfa_device = arn:aws:iam::ACCOUNT_ID:mfa/USERNAME
```

IAM permissions for auto-discovery and post-login checks: `iam:ListMFADevices`, `iam:GetUser`, `iam:ListAccessKeys` (and rotation actions if you use key rotation).

### "Access denied"

- Verify the MFA token is correct (6 digits)
- Check that the IAM user has permission to call `sts:GetSessionToken`
- Ensure the MFA device is properly configured in IAM

### "Invalid MFA token"

- MFA tokens are time-sensitive; ensure your device clock is synchronized
- Wait for a new token if you just used one (tokens are single-use)

### Credentials file not found

Ensure you have AWS credentials configured:

```bash
aws configure --profile myprofile-long-term
```

> **Note**: Profile names in the credentials file must end with `-long-term` for the script to recognize them.

## Security Considerations

- Long-term credentials remain in `~/.aws/credentials` (unchanged)
- Temporary credentials are stored alongside with expiration tracking
- Session tokens are valid for the specified duration (default 12 hours)
- Consider using shorter durations for sensitive accounts

## Integration with Shell

Add an alias to your `~/.zshrc` or `~/.bashrc`:

```bash
# Authenticate all AWS profiles
alias aws-auth='aws_mfa_login.py --all'

# Quick auth for specific profile
alias aws-auth-prod='aws_mfa_login.py -p prod'

# List profile status
alias aws-status='aws_mfa_login.py --list'
```

## AWS Administrator Guide: Enforcing MFA

For AWS administrators who want to enforce MFA for all human users in their organization.

### MFA Enforcement IAM Policy

Attach this policy to IAM users or groups to enforce MFA. Users without MFA can only:
- View their own account information
- Set up their MFA device
- Change their password

Once MFA is configured, they get full access (based on other attached policies).

```json
{
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "AllowViewAccountInfo",
            "Effect": "Allow",
            "Action": [
                "iam:GetAccountPasswordPolicy",
                "iam:ListVirtualMFADevices"
            ],
            "Resource": "*"
        },
        {
            "Sid": "AllowManageOwnPasswords",
            "Effect": "Allow",
            "Action": [
                "iam:ChangePassword",
                "iam:GetUser"
            ],
            "Resource": "arn:aws:iam::*:user/${aws:username}"
        },
        {
            "Sid": "AllowManageOwnAccessKeys",
            "Effect": "Allow",
            "Action": [
                "iam:CreateAccessKey",
                "iam:DeleteAccessKey",
                "iam:ListAccessKeys",
                "iam:UpdateAccessKey",
                "iam:GetAccessKeyLastUsed"
            ],
            "Resource": "arn:aws:iam::*:user/${aws:username}"
        },
        {
            "Sid": "AllowManageOwnMFA",
            "Effect": "Allow",
            "Action": [
                "iam:CreateVirtualMFADevice",
                "iam:DeleteVirtualMFADevice",
                "iam:ListMFADevices",
                "iam:EnableMFADevice",
                "iam:ResyncMFADevice"
            ],
            "Resource": [
                "arn:aws:iam::*:mfa/${aws:username}",
                "arn:aws:iam::*:user/${aws:username}"
            ]
        },
        {
            "Sid": "AllowDeactivateOwnMFAOnlyWhenUsingMFA",
            "Effect": "Allow",
            "Action": [
                "iam:DeactivateMFADevice"
            ],
            "Resource": [
                "arn:aws:iam::*:mfa/${aws:username}",
                "arn:aws:iam::*:user/${aws:username}"
            ],
            "Condition": {
                "Bool": {
                    "aws:MultiFactorAuthPresent": "true"
                }
            }
        },
        {
            "Sid": "DenyAllExceptListedIfNoMFA",
            "Effect": "Deny",
            "NotAction": [
                "iam:CreateVirtualMFADevice",
                "iam:EnableMFADevice",
                "iam:GetUser",
                "iam:GetMFADevice",
                "iam:ListMFADevices",
                "iam:ListVirtualMFADevices",
                "iam:ResyncMFADevice",
                "sts:GetSessionToken",
                "iam:ChangePassword",
                "iam:GetAccountPasswordPolicy"
            ],
            "Resource": "*",
            "Condition": {
                "BoolIfExists": {
                    "aws:MultiFactorAuthPresent": "false"
                }
            }
        }
    ]
}
```

### How to Apply

1. **Create the policy:**
   - Go to IAM → Policies → Create policy
   - Select JSON tab and paste the policy above
   - Name it `EnforceMFAForHumanUsers`

2. **Attach to users/groups:**
   - Attach to a group called `HumanUsers` or similar
   - Add all human IAM users to this group
   - Do NOT attach to service accounts/bots

3. **User workflow after policy is applied:**
   - User logs into AWS Console
   - Can only set up MFA (most actions denied)
   - Sets up MFA device in Security credentials
   - Signs out and signs back in with MFA
   - Now has full access based on other policies

### Service Accounts vs Human Users

| Type | MFA Required? | Policy |
|------|---------------|--------|
| Human users | ✅ Yes | Apply `EnforceMFAForHumanUsers` policy |
| Service accounts | ❌ No | Do NOT apply MFA enforcement |
| CI/CD pipelines | ❌ No | Use IAM roles with assume-role |

> **Best practice**: Use IAM roles for service accounts and CI/CD, not long-term access keys. This tool is designed for human users only.

### Testing the Policy

After applying the policy, test with a user that has MFA:

```bash
# Without MFA - should fail
aws sts get-caller-identity --profile myprofile-long-term

# With MFA (using this tool) - should succeed
./aws_mfa_login.py --profile myprofile
aws sts get-caller-identity --profile myprofile
```

## Contributing

Contributions are welcome! Please feel free to submit a Pull Request.

## License

MIT License - feel free to use and modify as needed.

## Acknowledgments

Inspired by [aws-mfa](https://github.com/broamski/aws-mfa) and the need for a simpler multi-profile MFA workflow.
