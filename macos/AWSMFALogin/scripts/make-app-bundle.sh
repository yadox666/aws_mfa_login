#!/usr/bin/env bash
# Build a double-clickable .app bundle for local testing (menu bar agent).
# Requires: Xcode Command Line Tools (swift, sips, iconutil).
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
# Repo root holds the single-source-of-truth VERSION file shared with the
# Windows .NET build and the Inno Setup installer.
REPO_ROOT="$(cd "$ROOT/../.." && pwd)"
VERSION_FILE="$REPO_ROOT/VERSION"
# Architecture selection. Lets us ship a separate "legacy" build for Intel Macs
# alongside the default Apple-Silicon build.
#   ARCH=native    -> host architecture only (default; matches prior behavior)
#   ARCH=arm64     -> Apple Silicon only
#   ARCH=x86_64    -> Intel only (legacy build for 2018–2020 Intel Macs on Sonoma+)
#   ARCH=universal -> x86_64 + arm64 fat binary (runs on both; Sonoma+)
ARCH="${ARCH:-native}"
case "$ARCH" in
	native)    ARCH_FLAGS=""                           ; ARCH_SUFFIX=""           ; ARCH_LABEL="native ($(uname -m))" ;;
	arm64)     ARCH_FLAGS="--arch arm64"               ; ARCH_SUFFIX=""           ; ARCH_LABEL="arm64 (Apple Silicon)" ;;
	x86_64)    ARCH_FLAGS="--arch x86_64"              ; ARCH_SUFFIX="-Intel"     ; ARCH_LABEL="x86_64 (Intel)" ;;
	universal) ARCH_FLAGS="--arch x86_64 --arch arm64" ; ARCH_SUFFIX="-Universal" ; ARCH_LABEL="universal (x86_64 + arm64)" ;;
	*) echo "error: unknown ARCH '$ARCH' (use: native | arm64 | x86_64 | universal)" >&2; exit 1 ;;
esac

# Default bundle name has no spaces (easier paths, scripts, quoting). The arch
# suffix keeps the Intel / universal artifacts from clobbering the default build.
APP_NAME="${APP_NAME:-AWS-MFA-Login${ARCH_SUFFIX}}"
DIST="${DIST:-$ROOT/dist}"

cd "$ROOT"

PLIST_SRC="$ROOT/AppResources/Info.plist"
if [[ ! -f "$PLIST_SRC" ]]; then
	echo "error: missing Info.plist at $PLIST_SRC"
	exit 1
fi

# Stamp CFBundleShortVersionString (marketing version) from the shared VERSION
# file. Strip surrounding whitespace and reject malformed values defensively so
# we never produce a bundle that AppKit / App Store would reject.
if [[ -f "$VERSION_FILE" ]]; then
	APP_VERSION="$(tr -d '[:space:]' <"$VERSION_FILE")"
	if [[ ! "$APP_VERSION" =~ ^[0-9]+(\.[0-9]+)*$ ]]; then
		echo "error: invalid version '$APP_VERSION' in $VERSION_FILE (expected dotted numeric)"
		exit 1
	fi
	/usr/libexec/PlistBuddy -c "Set :CFBundleShortVersionString $APP_VERSION" "$PLIST_SRC"
	echo "==> Stamped CFBundleShortVersionString: $APP_VERSION (from $VERSION_FILE)"
else
	echo "warn: $VERSION_FILE not found — keeping existing CFBundleShortVersionString"
fi

# Bump CFBundleVersion (build number) on every build. Keeps numeric build only — non-numeric values reset to 1.
CURRENT_BUILD="$(/usr/libexec/PlistBuddy -c 'Print CFBundleVersion' "$PLIST_SRC" 2>/dev/null || echo 0)"
if [[ "$CURRENT_BUILD" =~ ^[0-9]+$ ]]; then
	NEXT_BUILD=$((CURRENT_BUILD + 1))
else
	echo "warn: non-numeric CFBundleVersion '$CURRENT_BUILD' — resetting to 1"
	NEXT_BUILD=1
fi
/usr/libexec/PlistBuddy -c "Set :CFBundleVersion $NEXT_BUILD" "$PLIST_SRC"
echo "==> Bumped CFBundleVersion: $CURRENT_BUILD -> $NEXT_BUILD"

CURRENT_SHORT="$(/usr/libexec/PlistBuddy -c 'Print CFBundleShortVersionString' "$PLIST_SRC" 2>/dev/null || echo unknown)"
echo "    Version: $CURRENT_SHORT (build $NEXT_BUILD)"

echo "==> swift build -c release $ARCH_FLAGS --product AWSMFALogin  [$ARCH_LABEL]"
# shellcheck disable=SC2086  # ARCH_FLAGS is intentionally word-split (may be empty).
swift build -c release $ARCH_FLAGS --product AWSMFALogin

# Resolve the product directory straight from SwiftPM so we pick up the right
# per-arch path (.build/<triple>/release) or the merged universal path
# (.build/apple/Products/Release) without hardcoding the layout.
# shellcheck disable=SC2086
BIN_DIR="$(swift build -c release $ARCH_FLAGS --show-bin-path)"
BIN="$BIN_DIR/AWSMFALogin"
if [[ ! -x "$BIN" ]]; then
	echo "error: expected executable at $BIN"
	exit 1
fi

SRC_ICON="$ROOT/AppResources/AppIconSource.png"
if [[ ! -f "$SRC_ICON" ]]; then
	echo "error: missing icon source at $SRC_ICON"
	exit 1
fi

ICONSET="$(mktemp -d "${TMPDIR:-/tmp}/aws-mfa-iconset.XXXXXX")"
trap 'rm -rf "$ICONSET"' EXIT
mkdir "$ICONSET/AWSMFALogin.iconset"
IST="$ICONSET/AWSMFALogin.iconset"

echo "==> Building AppIcon.icns from AppIconSource.png"
sips -z 16 16 "$SRC_ICON" --out "$IST/icon_16x16.png" >/dev/null
sips -z 32 32 "$SRC_ICON" --out "$IST/icon_16x16@2x.png" >/dev/null
sips -z 32 32 "$SRC_ICON" --out "$IST/icon_32x32.png" >/dev/null
sips -z 64 64 "$SRC_ICON" --out "$IST/icon_32x32@2x.png" >/dev/null
sips -z 128 128 "$SRC_ICON" --out "$IST/icon_128x128.png" >/dev/null
sips -z 256 256 "$SRC_ICON" --out "$IST/icon_128x128@2x.png" >/dev/null
sips -z 256 256 "$SRC_ICON" --out "$IST/icon_256x256.png" >/dev/null
sips -z 512 512 "$SRC_ICON" --out "$IST/icon_256x256@2x.png" >/dev/null
sips -z 512 512 "$SRC_ICON" --out "$IST/icon_512x512.png" >/dev/null
sips -z 1024 1024 "$SRC_ICON" --out "$IST/icon_512x512@2x.png" >/dev/null

ICNS_TMP="$ICONSET/AppIcon.icns"
iconutil -c icns "$IST" -o "$ICNS_TMP"

APP="$DIST/${APP_NAME}.app"
rm -rf "$APP"
mkdir -p "$APP/Contents/MacOS" "$APP/Contents/Resources"

cp "$BIN" "$APP/Contents/MacOS/AWSMFALogin"
chmod +x "$APP/Contents/MacOS/AWSMFALogin"

cp "$ROOT/AppResources/Info.plist" "$APP/Contents/Info.plist"
cp "$ICNS_TMP" "$APP/Contents/Resources/AppIcon.icns"

if command -v codesign >/dev/null 2>&1; then
	echo "==> codesign (adhoc, for local Gatekeeper)"
	codesign --force --deep --sign - "$APP"
fi

echo ""
echo "Built: $APP  [$ARCH_LABEL]"
echo "Open:  open \"$APP\""
