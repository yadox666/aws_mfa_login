#!/usr/bin/env bash
# Build BOTH single-architecture macOS app bundles (Apple Silicon arm64 and Intel
# x86_64) and package each as its own .zip in dist/. The zip name carries the
# marketing version, OS, and architecture so the two artifacts never collide and
# are self-describing for distribution, e.g.:
#
#   dist/AWS-MFA-Login-1.8.0-macos-arm64.zip    (Apple Silicon)
#   dist/AWS-MFA-Login-1.8.0-macos-x86_64.zip   (Intel, 2018–2020 Macs on Sonoma+)
#
# Both bundles keep a clean inner name (AWS-MFA-Login.app) so end users always see
# the same app regardless of which zip they downloaded.
#
# Requires: Xcode Command Line Tools (swift, sips, iconutil, ditto, codesign).
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
# Repo root holds the single-source-of-truth VERSION file shared across builds.
REPO_ROOT="$(cd "$ROOT/../.." && pwd)"
VERSION_FILE="$REPO_ROOT/VERSION"

DIST="${DIST:-$ROOT/dist}"
# Clean inner bundle name (no spaces, no arch suffix) shared by both zips.
APP_BASENAME="${APP_NAME:-AWS-MFA-Login}"
OS_TAG="macos"
# Architectures to build, in order. Override to e.g. "arm64" for a single one.
ARCHES="${ARCHES:-arm64 x86_64}"

# Resolve and validate the marketing version up front so a bad VERSION file fails
# before we spend minutes compiling.
if [[ ! -f "$VERSION_FILE" ]]; then
	echo "error: missing version file at $VERSION_FILE" >&2
	exit 1
fi
VERSION="$(tr -d '[:space:]' <"$VERSION_FILE")"
if [[ ! "$VERSION" =~ ^[0-9]+(\.[0-9]+)*$ ]]; then
	echo "error: invalid version '$VERSION' in $VERSION_FILE (expected dotted numeric)" >&2
	exit 1
fi

mkdir -p "$DIST"

echo "==> Releasing $APP_BASENAME v$VERSION for: $ARCHES"
echo ""

ZIPS=()
for arch in $ARCHES; do
	# Build into a private staging dir with the clean app name, so the per-arch
	# default suffixing in make-app-bundle.sh can't clobber the previous arch's
	# bundle before we zip it.
	STAGING="$(mktemp -d "${TMPDIR:-/tmp}/aws-mfa-release-${arch}.XXXXXX")"

	echo "==> [$arch] Building bundle"
	APP_NAME="$APP_BASENAME" DIST="$STAGING" ARCH="$arch" "$SCRIPT_DIR/make-app-bundle.sh"

	APP="$STAGING/${APP_BASENAME}.app"
	if [[ ! -d "$APP" ]]; then
		echo "error: expected bundle at $APP" >&2
		rm -rf "$STAGING"
		exit 1
	fi

	ZIP="$DIST/${APP_BASENAME}-${VERSION}-${OS_TAG}-${arch}.zip"
	rm -f "$ZIP"
	# ditto is the macOS-correct archiver for .app bundles: it preserves symlinks,
	# resource forks, and the code signature that a plain `zip` would mangle.
	echo "==> [$arch] Zipping -> $ZIP"
	ditto -c -k --sequesterRsrc --keepParent "$APP" "$ZIP"

	rm -rf "$STAGING"
	ZIPS+=("$ZIP")
	echo ""
done

echo "Done. Release archives in $DIST:"
if [[ ${#ZIPS[@]} -gt 0 ]]; then
	for z in "${ZIPS[@]}"; do
		# Human-readable size next to each artifact.
		SIZE="$(du -h "$z" | cut -f1)"
		echo "  $(basename "$z")  ($SIZE)"
	done
else
	echo "  (none — ARCHES was empty)"
fi
