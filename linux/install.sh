#!/usr/bin/env bash
# Install or update AWS MFA Login for the current GNOME user (Shell 46-51).
#   ./install.sh               install dependencies, then install/update and enable
#   ./install.sh --check       report whether the installed copy is current
#   ./install.sh --force       reinstall even when files are already current
#   ./install.sh --no-deps     do not install missing system packages
#   ./install.sh --uninstall   disable and remove the UI; preserve AWS data/settings
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
UUID="aws-mfa-login@local"
SOURCE="$SCRIPT_DIR/$UUID"
EXTENSIONS_HOME="${XDG_DATA_HOME:-$HOME/.local/share}/gnome-shell/extensions"
TARGET="$EXTENSIONS_HOME/$UUID"
APPLICATIONS_HOME="${XDG_DATA_HOME:-$HOME/.local/share}/applications"
DESKTOP_FILE="$APPLICATIONS_HOME/com.github.yadox666.AWSMFALogin.desktop"

say() { printf '%s\n' "$*"; }
die() { say "error: $*" >&2; exit 1; }

mode="install"
force=0
install_deps=1
for argument in "$@"; do
	case "$argument" in
	--check) mode="check" ;;
	--force) force=1 ;;
	--no-deps) install_deps=0 ;;
	--update) mode="install" ;;
	--uninstall) mode="uninstall" ;;
	-h | --help)
		sed -n '2,7p' "$0" | sed 's/^# \{0,1\}//'
		exit 0
		;;
	*) die "unknown option: $argument (use --help)" ;;
	esac
done

if [[ "$mode" == "uninstall" ]]; then
	if command -v gnome-extensions >/dev/null 2>&1; then
		gnome-extensions disable "$UUID" >/dev/null 2>&1 || true
	fi
	rm -rf -- "$TARGET"
	rm -f -- "$DESKTOP_FILE"
	if command -v update-desktop-database >/dev/null 2>&1; then
		update-desktop-database "$APPLICATIONS_HOME" >/dev/null 2>&1 || true
	fi
	say "AWS MFA Login removed. ~/.aws and application settings were preserved."
	exit 0
fi

((EUID != 0)) ||
	die "run this installer as your desktop user, without sudo"
[[ -d "$SOURCE" ]] || die "extension source not found: $SOURCE"
[[ -f "$REPO_ROOT/VERSION" ]] || die "repository VERSION file not found"
command -v python3 >/dev/null 2>&1 || die "python3 is required"
command -v gnome-shell >/dev/null 2>&1 ||
	die "GNOME Shell is not installed; this interface requires GNOME"
command -v gnome-extensions >/dev/null 2>&1 ||
	die "gnome-extensions is required (normally supplied with GNOME Shell)"

shell_version_output="$(gnome-shell --version 2>/dev/null || true)"
shell_major="$(python3 - "$shell_version_output" <<'PY'
import re
import sys

match = re.search(r"\d+", sys.argv[1])
print(match.group(0) if match else "")
PY
)"
[[ -n "$shell_major" ]] ||
	die "could not determine the GNOME Shell version from: $shell_version_output"

supported_versions="$(python3 - "$SOURCE/metadata.json" <<'PY'
import json
import sys

with open(sys.argv[1], encoding="utf-8") as metadata:
    print(" ".join(json.load(metadata)["shell-version"]))
PY
)"
if [[ " $supported_versions " != *" $shell_major "* ]]; then
	die "GNOME Shell $shell_major is unsupported; supported versions: $supported_versions"
fi
say "Detected $shell_version_output (supported)."

as_root() {
	if command -v sudo >/dev/null 2>&1; then
		sudo "$@"
	else
		die "sudo is required to install missing package(s): $*"
	fi
}

install_packages() {
	local package missing=() available=()
	if command -v apt-get >/dev/null 2>&1; then
		local wanted=(python3 python3-gi gir1.2-gtk-4.0 gir1.2-adw-1)
		for package in "${wanted[@]}"; do
			dpkg-query -W -f='${Status}' "$package" 2>/dev/null |
				grep -q 'install ok installed' || missing+=("$package")
		done
		((${#missing[@]})) || return 0
		say "Installing missing packages: ${missing[*]}"
		as_root apt-get update -qq
		for package in "${missing[@]}"; do
			if apt-cache show "$package" >/dev/null 2>&1; then
				available+=("$package")
			else
				say "warning: package is unavailable: $package" >&2
			fi
		done
		((${#available[@]})) &&
			as_root apt-get install -y "${available[@]}"
	elif command -v dnf >/dev/null 2>&1; then
		local wanted=(python3 python3-gobject gtk4 libadwaita)
		for package in "${wanted[@]}"; do
			rpm -q "$package" >/dev/null 2>&1 || missing+=("$package")
		done
		((${#missing[@]})) || return 0
		say "Installing missing packages: ${missing[*]}"
		as_root dnf install -y --skip-unavailable "${missing[@]}"
	elif command -v pacman >/dev/null 2>&1; then
		local wanted=(python python-gobject gtk4 libadwaita)
		for package in "${wanted[@]}"; do
			pacman -Q "$package" >/dev/null 2>&1 || missing+=("$package")
		done
		((${#missing[@]})) || return 0
		say "Installing missing packages: ${missing[*]}"
		as_root pacman -S --needed "${missing[@]}"
	else
		say "warning: package manager not recognized; checking dependencies only" >&2
	fi
}

if [[ "$mode" == "install" && "$install_deps" == "1" ]]; then
	install_packages ||
		die "dependency installation failed; fix the error or retry with --no-deps"
fi

if ! python3 - <<'PY'
import gi

gi.require_version("Gtk", "4.0")
gi.require_version("Adw", "1")
from gi.repository import Adw, Gtk  # noqa: F401

if (Adw.get_major_version(), Adw.get_minor_version()) < (1, 4):
    raise RuntimeError("Libadwaita 1.4 or newer is required")
PY
then
	cat >&2 <<'EOF'
error: GTK4, Libadwaita 1.4+, and Python GObject bindings are required.

Debian/Ubuntu: sudo apt install python3-gi gir1.2-gtk-4.0 gir1.2-adw-1
Fedora:        sudo dnf install python3-gobject gtk4 libadwaita
Arch:          sudo pacman -S python-gobject gtk4 libadwaita
EOF
	exit 1
fi

mkdir -p "$EXTENSIONS_HOME" "$APPLICATIONS_HOME"
STAGING_ROOT="$(mktemp -d "$EXTENSIONS_HOME/.${UUID}.install.XXXXXX")"
STAGED_EXTENSION="$STAGING_ROOT/extension"
STAGED_DESKTOP="$(mktemp "$APPLICATIONS_HOME/.aws-mfa-login.desktop.XXXXXX")"
cleanup() {
	rm -rf -- "$STAGING_ROOT"
	rm -f -- "$STAGED_DESKTOP"
}
trap cleanup EXIT

mkdir -p "$STAGED_EXTENSION"
cp -a "$SOURCE/." "$STAGED_EXTENSION/"
cp "$REPO_ROOT/VERSION" "$STAGED_EXTENSION/VERSION"
python3 - "$STAGED_EXTENSION" <<'PY'
import pathlib
import shutil
import sys

root = pathlib.Path(sys.argv[1])
for cache in root.rglob("__pycache__"):
    shutil.rmtree(cache)
for bytecode in root.rglob("*.pyc"):
    bytecode.unlink()
PY
chmod 0700 \
	"$STAGED_EXTENSION/helpers/app.py" \
	"$STAGED_EXTENSION/helpers/aws_backend.py"

python3 - \
	"$SCRIPT_DIR/aws-mfa-login.desktop.in" \
	"$STAGED_DESKTOP" \
	"$TARGET" <<'PY'
import pathlib
import sys

template, output, target = map(pathlib.Path, sys.argv[1:])
text = template.read_text(encoding="utf-8")
text = text.replace("@APP_PATH@", str(target / "helpers" / "app.py"))
text = text.replace("@ICON_PATH@", str(target / "icons" / "key-symbolic.svg"))
output.write_text(text, encoding="utf-8")
output.chmod(0o644)
PY

new_version="$(tr -d '[:space:]' <"$STAGED_EXTENSION/VERSION")"
status="new"
old_version="not installed"
if [[ -d "$TARGET" ]]; then
	old_version="$(tr -d '[:space:]' <"$TARGET/VERSION" 2>/dev/null || echo unknown)"
	if diff -rq -x __pycache__ -x '*.pyc' \
		"$STAGED_EXTENSION" "$TARGET" >/dev/null 2>&1 &&
		[[ -f "$DESKTOP_FILE" ]] &&
		cmp -s "$STAGED_DESKTOP" "$DESKTOP_FILE"; then
		status="current"
	elif [[ "$old_version" == "$new_version" ]]; then
		status="changed"
	else
		status="update"
	fi
fi

say "Installed version: $old_version"
say "Repository version: $new_version"
case "$status" in
current) say "Status: up to date." ;;
changed) say "Status: files changed; reinstall required." ;;
update) say "Status: update available." ;;
new) say "Status: not installed." ;;
esac

if [[ -d "/usr/share/gnome-shell/extensions/$UUID" ]]; then
	say "warning: a system copy also exists in /usr/share/gnome-shell/extensions/$UUID" >&2
	say "         the per-user copy installed here takes precedence" >&2
fi

if [[ "$mode" == "check" ]]; then
	[[ "$status" == "current" ]]
	exit $?
fi

changed=0
if [[ "$status" != "current" || "$force" == "1" ]]; then
	changed=1
	gnome-extensions disable "$UUID" >/dev/null 2>&1 || true
	EXTENSION_BACKUP="$EXTENSIONS_HOME/.${UUID}.previous"
	DESKTOP_BACKUP="$APPLICATIONS_HOME/.com.github.yadox666.AWSMFALogin.desktop.previous"
	rm -rf -- "$EXTENSION_BACKUP"
	rm -f -- "$DESKTOP_BACKUP"

	if [[ -d "$TARGET" ]]; then
		mv "$TARGET" "$EXTENSION_BACKUP"
	fi
	if ! mv "$STAGED_EXTENSION" "$TARGET"; then
		[[ ! -d "$EXTENSION_BACKUP" ]] || mv "$EXTENSION_BACKUP" "$TARGET"
		die "could not install the extension; the previous copy was restored"
	fi
	if [[ -f "$DESKTOP_FILE" ]]; then
		mv "$DESKTOP_FILE" "$DESKTOP_BACKUP"
	fi
	if ! mv "$STAGED_DESKTOP" "$DESKTOP_FILE"; then
		rm -rf -- "$TARGET"
		[[ ! -d "$EXTENSION_BACKUP" ]] || mv "$EXTENSION_BACKUP" "$TARGET"
		[[ ! -f "$DESKTOP_BACKUP" ]] || mv "$DESKTOP_BACKUP" "$DESKTOP_FILE"
		die "could not install the launcher; the previous copy was restored"
	fi
	rm -rf -- "$EXTENSION_BACKUP"
	rm -f -- "$DESKTOP_BACKUP"
	say "Installed extension: $TARGET"
	say "Installed launcher:  $DESKTOP_FILE"
else
	say "No files needed updating (use --force to reinstall)."
fi

if command -v update-desktop-database >/dev/null 2>&1; then
	update-desktop-database "$APPLICATIONS_HOME" >/dev/null 2>&1 || true
fi

ensure_enabled_on_next_login() {
	command -v gsettings >/dev/null 2>&1 || return 0
	local enabled updated
	enabled="$(gsettings get org.gnome.shell enabled-extensions 2>/dev/null || true)"
	[[ -n "$enabled" && "$enabled" != *"'$UUID'"* ]] || return 0
	updated="$(python3 - "$enabled" "$UUID" <<'PY'
import ast
import sys

raw = sys.argv[1].removeprefix("@as ").strip()
extensions = ast.literal_eval(raw) if raw else []
if sys.argv[2] not in extensions:
    extensions.append(sys.argv[2])
print(extensions)
PY
	)" && gsettings set org.gnome.shell enabled-extensions "$updated" \
		>/dev/null 2>&1 || true
}

if gnome-extensions enable "$UUID" >/dev/null 2>&1; then
	say "Extension enabled."
else
	ensure_enabled_on_next_login
	say "The running GNOME Shell has not loaded the installed metadata yet."
fi

if ((changed)); then
	say
	say "To load this version:"
	if [[ "${XDG_SESSION_TYPE:-}" == "x11" ]]; then
		say "  Press Alt+F2, enter r, and press Enter; or log out and back in."
	else
		say "  Log out and back in (required on Wayland for new/updated extensions)."
	fi
	say "After login, verify with: gnome-extensions info $UUID"
fi
