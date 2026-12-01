#!/usr/bin/env bash
# Remove the extension and launcher. AWS credentials and app settings are preserved.
set -euo pipefail

UUID="aws-mfa-login@local"
TARGET="${XDG_DATA_HOME:-$HOME/.local/share}/gnome-shell/extensions/$UUID"
DESKTOP_FILE="${XDG_DATA_HOME:-$HOME/.local/share}/applications/com.github.yadox666.AWSMFALogin.desktop"

if command -v gnome-extensions >/dev/null; then
	gnome-extensions disable "$UUID" 2>/dev/null || true
fi

rm -rf "$TARGET"
rm -f "$DESKTOP_FILE"

echo "Removed AWS MFA Login from GNOME."
echo "Preserved ~/.aws, ~/.config/aws-mfa-login, and ~/.local/state/aws-mfa-login."
