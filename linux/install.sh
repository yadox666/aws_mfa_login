#!/usr/bin/env bash
# Install AWS MFA Login for the current GNOME user. No sudo and no system writes.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
UUID="aws-mfa-login@local"
SOURCE="$SCRIPT_DIR/$UUID"
EXTENSIONS_HOME="${XDG_DATA_HOME:-$HOME/.local/share}/gnome-shell/extensions"
TARGET="$EXTENSIONS_HOME/$UUID"
APPLICATIONS_HOME="${XDG_DATA_HOME:-$HOME/.local/share}/applications"
DESKTOP_FILE="$APPLICATIONS_HOME/com.github.yadox666.AWSMFALogin.desktop"

if ! command -v python3 >/dev/null; then
	echo "error: python3 is required" >&2
	exit 1
fi

if ! python3 - <<'PY'
import gi
gi.require_version("Gtk", "4.0")
gi.require_version("Adw", "1")
from gi.repository import Adw, Gtk

if (Adw.get_major_version(), Adw.get_minor_version()) < (1, 4):
    raise RuntimeError("Libadwaita 1.4 or newer is required")
PY
then
	cat >&2 <<'EOF'
error: GTK4, Libadwaita, and Python GObject bindings are required.

Ubuntu/Debian: sudo apt install python3-gi gir1.2-gtk-4.0 gir1.2-adw-1
Fedora:        sudo dnf install python3-gobject gtk4 libadwaita
Arch:          sudo pacman -S python-gobject gtk4 libadwaita
EOF
	exit 1
fi

mkdir -p "$EXTENSIONS_HOME" "$APPLICATIONS_HOME"
STAGING="$(mktemp -d "$EXTENSIONS_HOME/.${UUID}.install.XXXXXX")"
trap 'rm -rf "$STAGING"' EXIT
cp -a "$SOURCE/." "$STAGING/"
cp "$SCRIPT_DIR/../VERSION" "$STAGING/VERSION"
chmod 0700 "$STAGING/helpers/app.py" "$STAGING/helpers/aws_backend.py"

if [[ -d "$TARGET" ]]; then
	BACKUP="$EXTENSIONS_HOME/.${UUID}.previous"
	rm -rf "$BACKUP"
	mv "$TARGET" "$BACKUP"
	if ! mv "$STAGING" "$TARGET"; then
		mv "$BACKUP" "$TARGET"
		exit 1
	fi
	rm -rf "$BACKUP"
else
	mv "$STAGING" "$TARGET"
fi
trap - EXIT

python3 - "$SCRIPT_DIR/aws-mfa-login.desktop.in" "$DESKTOP_FILE" "$TARGET" <<'PY'
import pathlib
import sys

template, output, target = map(pathlib.Path, sys.argv[1:])
text = template.read_text(encoding="utf-8")
text = text.replace("@APP_PATH@", str(target / "helpers" / "app.py"))
text = text.replace("@ICON_PATH@", str(target / "icons" / "key-symbolic.svg"))
output.write_text(text, encoding="utf-8")
output.chmod(0o644)
PY

if command -v update-desktop-database >/dev/null; then
	update-desktop-database "$APPLICATIONS_HOME" >/dev/null 2>&1 || true
fi

echo "Installed AWS MFA Login:"
echo "  Extension: $TARGET"
echo "  Launcher:  $DESKTOP_FILE"
echo
if command -v gnome-extensions >/dev/null; then
	if gnome-extensions enable "$UUID" 2>/dev/null; then
		echo "Extension enabled."
	else
		echo "Log out and back in, then run: gnome-extensions enable $UUID"
	fi
else
	echo "Enable '$UUID' with the GNOME Extensions app after logging out and back in."
fi
