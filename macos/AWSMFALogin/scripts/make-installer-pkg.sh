#!/usr/bin/env bash
# Build AWS-MFA-Login.app (via make-app-bundle.sh), embed README + install note, then produce a .pkg that installs to /Applications.
# Requires: Xcode Command Line Tools (swift, pkgbuild). Same signing caveats as make-app-bundle.sh (adhoc).
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
REPO_ROOT="$(cd "$ROOT/../.." && pwd)"

DIST="${DIST:-$ROOT/dist}"

# Mirror make-app-bundle.sh's ARCH → suffix mapping so the .pkg wraps the matching
# bundle (e.g. ARCH=x86_64 → AWS-MFA-Login-Intel.app / .pkg).
ARCH="${ARCH:-native}"
case "$ARCH" in
	native|arm64) ARCH_SUFFIX="" ;;
	x86_64)       ARCH_SUFFIX="-Intel" ;;
	universal)    ARCH_SUFFIX="-Universal" ;;
	*) echo "error: unknown ARCH '$ARCH' (use: native | arm64 | x86_64 | universal)" >&2; exit 1 ;;
esac
APP_NAME="${APP_NAME:-AWS-MFA-Login${ARCH_SUFFIX}}"
# Pass both down so the bundle build produces exactly the artifact we wrap here.
export APP_NAME ARCH

"$SCRIPT_DIR/make-app-bundle.sh"

APP="$DIST/${APP_NAME}.app"
if [[ ! -d "$APP" ]]; then
	echo "error: missing bundle at $APP"
	exit 1
fi

README_SRC="$REPO_ROOT/README.md"
if [[ ! -f "$README_SRC" ]]; then
	echo "error: missing repo README at $README_SRC"
	exit 1
fi

RES="$APP/Contents/Resources"
mkdir -p "$RES"
cp "$README_SRC" "$RES/README.md"

cat > "$RES/INSTALL_NOTE.txt" <<'EOF'
AWS MFA Login — installer note
==============================

What this package does
----------------------
This installer copies AWS-MFA-Login.app into your Applications folder.
You do not need to drag the app there yourself.

Launching the app
-----------------
1. Open Finder and go to Applications.
2. Double-click AWS-MFA-Login.
3. A window opens with your profiles and settings. The app also adds a key icon near the clock when the menu bar has room.
4. If the menu bar is full and the icon is hidden, open AWS-MFA-Login again. The window is the way in. Closing the window leaves the app running.
5. When the app starts at login, it stays in the menu bar and leaves the window closed until you open it yourself.

AWS credentials
---------------
Configure ~/.aws/credentials using the in-app guide:
window → Settings… → How to set up ~/.aws…
(The same guide is available from the menu bar icon when that icon is visible.)

The full project README is bundled inside the app:
Right-click AWS-MFA-Login.app → Show Package Contents → Contents → Resources → README.md

macOS security
--------------
Depending on how this app was signed, macOS may warn about an unidentified developer.
Use System Settings → Privacy & Security → Open Anyway if appropriate (wording varies by macOS version).
EOF

if command -v codesign >/dev/null 2>&1; then
	echo "==> Re-signing bundle after adding Resources (adhoc)"
	codesign --force --deep --sign - "$APP"
fi

PKG_VERSION="$(
	/usr/libexec/PlistBuddy -c 'Print CFBundleShortVersionString' "$APP/Contents/Info.plist" 2>/dev/null || echo 1.0.0
)"

STAGING="$(mktemp -d "${TMPDIR:-/tmp}/aws-mfa-pkg-staging.XXXXXX")"
trap 'rm -rf "$STAGING"' EXIT

mkdir -p "$STAGING/payload/Applications"
ditto "$APP" "$STAGING/payload/Applications/${APP_NAME}.app"

PKG_OUT="$DIST/${APP_NAME}.pkg"
rm -f "$PKG_OUT"

echo "==> pkgbuild → $PKG_OUT"
pkgbuild \
	--root "$STAGING/payload" \
	--identifier "local.AWSMFALogin${ARCH_SUFFIX}.pkg" \
	--version "$PKG_VERSION" \
	--install-location "/" \
	"$PKG_OUT"

echo ""
echo "Built: $PKG_OUT"
echo "Install: double-click the .pkg (admin password required), then open Applications → AWS-MFA-Login."
