# AWS MFA Login for GNOME Shell 46–51

Native GNOME port of the macOS AWS MFA Login menu-bar app. It adds a key indicator
to the GNOME top bar and a GTK4/Libadwaita window that can also be opened from the
Applications overview.

## Platform

- GNOME Shell **46, 47, 48, 49, 50, or 51** (ESM extension framework)
- Wayland or X11
- Python 3
- GTK 4, Libadwaita 1, and Python GObject bindings
- No boto3, AWS CLI, Node.js, or embedded browser at runtime

The extension supports the ESM-based Shell releases from 46 through 51, including
GNOME Shell 48 on Debian 13. Earlier releases use older extension APIs and are not
declared compatible.

## Feature parity

- GNOME top-bar key indicator with live signed-in count
- Green authenticated / red authentication-required profile indicators
- Active, expired, and never-signed-in session states
- Per-profile sign-in, forced renewal, and AWS Console link
- Sign in to all profiles
- Native main window with profile identity, account, key age, and status
- Structured profile editor (add, update, paste, and delete)
- Six-digit TOTP dialog with account ID and three retry attempts
- Automatic MFA-device discovery through `iam:ListMFADevices`
- TOTP-only validation; WebAuthn/U2F/SMS devices are rejected clearly
- Atomic `~/.aws/credentials` updates with mode `0600`
- Access-key age checks, extra-key cleanup, and rotation
- Expiring/expired/rotation notifications
- Optional automatic sign-in prompt when a session expires
- Settings for session duration, key age, warning window, extra-key policy,
  notifications, and automatic sign-in
- Daily owner-only logs with no credentials or tokens
- Automatic startup whenever the GNOME extension is enabled

The GNOME equivalent of macOS **Open at Login** is enabling the extension. GNOME
loads enabled extensions for every Shell session, so a separate autostart entry is
neither needed nor created.

## Install from the repository

The installer detects `apt`, `dnf`, or `pacman` and installs missing UI
dependencies. It asks for `sudo` only for system packages; the installer itself
must run as the desktop user:

```bash
cd linux
chmod +x install.sh uninstall.sh build-extension.sh
./install.sh
```

This command installs a new copy or updates an existing one, installs the
Applications launcher, enables the extension, and preserves `~/.aws` and the app
settings. Useful maintenance commands:

```bash
./install.sh --check       # exit 1 when an install/update is needed
./install.sh --force       # reinstall the current version
./install.sh --no-deps     # never invoke sudo/package manager
./install.sh --uninstall   # remove the UI and preserve AWS data/settings
```

On Wayland, log out and back in after a new installation or update so GNOME Shell
loads the new metadata and code. This is especially important when upgrading from
the old Shell-51-only package: the running Shell may continue to report
**Out of date** until the next session. Then verify with:

```bash
gnome-extensions info aws-mfa-login@local
```

Open the standalone interface from the Applications overview by searching for
**AWS MFA Login**. Closing its window leaves the top-bar indicator running.

## Build the extension archive

```bash
cd linux
./build-extension.sh
```

Output:

```text
linux/dist/AWS-MFA-Login-<version>-gnome-shell-46-51.zip
```

The zip has the GNOME extension layout (`metadata.json` at its root) and can be
installed with:

```bash
gnome-extensions install --force \
  dist/AWS-MFA-Login-1.9.1-gnome-shell-46-51.zip
```

The Applications launcher is installed by `install.sh`, because the GNOME extension
zip format only installs extension files.

## Test

Backend tests run on any platform with Python 3:

```bash
python3 -m unittest discover -s linux/tests -v
```

On GNOME 46–51, monitor extension output with:

```bash
journalctl --user -f -o cat /usr/bin/gnome-shell
```

For a nested Wayland test session, use the GNOME Shell development command provided
by your distribution and enable `aws-mfa-login@local` inside that session.

## Architecture

`extension.js` runs inside GNOME Shell. To protect Shell stability, it only:

- renders redacted status returned as JSON;
- refreshes local status asynchronously every 60 seconds;
- displays Shell notifications; and
- launches the fixed-path GTK helper with fixed argument arrays.

`helpers/app.py` owns all windows and dialogs. `helpers/aws_backend.py` reads and
writes AWS INI files and signs AWS STS/IAM Query API requests with Signature V4.
AWS credentials never enter the GNOME Shell process or command-line arguments.

## SECURITY NOTES

- Long-term keys remain in `~/.aws/credentials`; the extension does not create a
  second credential store.
- Credentials, session tokens, MFA codes, authorization headers, and secrets are
  never logged or returned in status JSON.
- Credential and settings files are written atomically with owner-only permissions.
- AWS requests go directly to official regional STS endpoints and the global IAM
  endpoint over HTTPS.
- Rotated secrets are backed up to `~/.aws/credentials.deactivated` with mode
  `0600`, matching the macOS application. Protect or remove old backups according
  to your organization's retention policy.
- The extension and helper run entirely as the signed-in user and never invoke
  `sudo` or modify system files.
- Before organization-wide deployment, test the package on the exact GNOME Shell
  distribution build and submit it to the GNOME Extensions review process.
