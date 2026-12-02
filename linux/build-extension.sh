#!/usr/bin/env bash
# Validate and package the GNOME Shell 46-51 extension.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
UUID="aws-mfa-login@local"
SOURCE="$SCRIPT_DIR/$UUID"
VERSION="$(tr -d '[:space:]' <"$REPO_ROOT/VERSION")"
DIST="$SCRIPT_DIR/dist"
OUTPUT="$DIST/AWS-MFA-Login-${VERSION}-gnome-shell-46-51.zip"
STAGING="$(mktemp -d "${TMPDIR:-/tmp}/aws-mfa-gnome.XXXXXX")"
trap 'rm -rf "$STAGING"' EXIT

python3 -m py_compile \
	"$SOURCE/helpers/aws_backend.py" \
	"$SOURCE/helpers/app.py"
python3 -m json.tool "$SOURCE/metadata.json" >/dev/null

if command -v node >/dev/null; then
	node --input-type=module --check <"$SOURCE/extension.js"
fi

mkdir -p "$DIST"
rm -f "$OUTPUT"
cp -a "$SOURCE/." "$STAGING/"
cp "$REPO_ROOT/VERSION" "$STAGING/VERSION"
(
	cd "$STAGING"
	zip -q -r "$OUTPUT" \
		VERSION metadata.json extension.js stylesheet.css icons helpers \
		-x '*/__pycache__/*' '*.pyc'
)

unzip -tq "$OUTPUT"
echo "Built: $OUTPUT"
du -h "$OUTPUT"
