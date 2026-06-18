#!/usr/bin/env bash
# ---------------------------------------------------------------------------
# build-app-macos.sh
#
# Build a self-contained Windows x64 AWSMFALogin.exe from macOS (or Linux).
# Mirrors scripts/build-app.ps1 without requiring PowerShell.
#
# Requirements:
#   .NET 8 SDK  https://dotnet.microsoft.com/download/dotnet/8.0
#               (brew install dotnet@8  OR  ~/.dotnet from the official installer)
#
# Usage:
#   bash scripts/build-app-macos.sh                  # self-contained (~180 MB)
#   bash scripts/build-app-macos.sh --framework-dep  # framework-dependent (~5 MB)
#
# Optional env-var overrides:
#   CONFIGURATION   (default: Release)
#   RUNTIME         (default: win-x64)
# ---------------------------------------------------------------------------
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_DIR="$(dirname "$SCRIPT_DIR")"
CSPROJ="$PROJECT_DIR/AWSMFALogin.csproj"
DIST_DIR="$PROJECT_DIR/dist"
SRC_PNG="$PROJECT_DIR/AppResources/AppIconSource.png"
DST_ICO="$PROJECT_DIR/AppResources/AppIcon.ico"

CONFIGURATION="${CONFIGURATION:-Release}"
RUNTIME="${RUNTIME:-win-x64}"
SELF_CONTAINED="true"

for arg in "$@"; do
    case "$arg" in
        --framework-dep|--framework-dependent)
            SELF_CONTAINED="false"
            ;;
        *)
            echo "Unknown argument: $arg" >&2
            echo "Usage: $0 [--framework-dep]" >&2
            exit 1
            ;;
    esac
done

# ---------------------------------------------------------------------------
# Locate dotnet — the official macOS installer puts it in ~/.dotnet, Homebrew
# puts it under /opt/homebrew (Apple Silicon) or /usr/local (Intel).
# ---------------------------------------------------------------------------
if ! command -v dotnet &>/dev/null; then
    for candidate in \
        "$HOME/.dotnet/dotnet" \
        "/opt/homebrew/bin/dotnet" \
        "/usr/local/bin/dotnet" \
        "/usr/local/share/dotnet/dotnet"; do
        if [[ -x "$candidate" ]]; then
            export PATH="$(dirname "$candidate"):$PATH"
            break
        fi
    done
fi

if ! command -v dotnet &>/dev/null; then
    echo "Error: dotnet not found." >&2
    echo "Install the .NET 8 SDK from https://dotnet.microsoft.com/download/dotnet/8.0" >&2
    echo "  or:  brew install dotnet@8" >&2
    exit 1
fi

DOTNET_VER="$(dotnet --version)"
echo "==> dotnet $DOTNET_VER"

# ---------------------------------------------------------------------------
# Generate AppResources/AppIcon.ico from AppIconSource.png.
# Uses sips (built into macOS) for resizing and Python 3 (built into macOS)
# to write the binary ICO format — no external tools required.
# The .ico is optional: the csproj only embeds it when the file exists.
# ---------------------------------------------------------------------------
generate_ico() {
    if [[ ! -f "$SRC_PNG" ]]; then
        echo "Warning: $SRC_PNG not found — skipping icon generation (exe will use default icon)." >&2
        return 0
    fi

    if [[ -f "$DST_ICO" && "$DST_ICO" -nt "$SRC_PNG" ]]; then
        echo "AppIcon.ico is up to date."
        return 0
    fi

    if ! command -v sips &>/dev/null; then
        echo "Warning: sips not found — skipping icon generation (exe will use default icon)." >&2
        return 0
    fi

    echo "==> Generating AppIcon.ico"
    python3 - "$SRC_PNG" "$DST_ICO" <<'PYEOF'
import struct, sys, os, subprocess, tempfile

src, dst = sys.argv[1], sys.argv[2]
sizes = [16, 24, 32, 48, 64, 128, 256]
png_data = []

with tempfile.TemporaryDirectory() as tmp:
    for size in sizes:
        out = os.path.join(tmp, f'icon_{size}.png')
        subprocess.run(
            ['sips', '-z', str(size), str(size), src, '--out', out],
            check=True, capture_output=True
        )
        with open(out, 'rb') as f:
            png_data.append(f.read())

# ICO file: 6-byte header + 16-byte ICONDIRENTRY per image + PNG payloads.
ico = struct.pack('<HHH', 0, 1, len(sizes))   # reserved, type=1 (icon), count
offset = 6 + 16 * len(sizes)
for i, size in enumerate(sizes):
    w = 0 if size >= 256 else size             # 0 encodes 256 in ICO format
    h = 0 if size >= 256 else size
    ico += struct.pack('<BBBBHHII', w, h, 0, 0, 1, 32, len(png_data[i]), offset)
    offset += len(png_data[i])
for data in png_data:
    ico += data

with open(dst, 'wb') as f:
    f.write(ico)
print(f'Generated: {dst}')
PYEOF
}

generate_ico

# ---------------------------------------------------------------------------
# Build
# ---------------------------------------------------------------------------
rm -rf "$DIST_DIR"
mkdir -p "$DIST_DIR"

echo "==> dotnet publish ($CONFIGURATION, $RUNTIME, self-contained=$SELF_CONTAINED)"
# EnableWindowsTargeting=true lets a non-Windows SDK target net8.0-windows.
dotnet publish "$CSPROJ" \
    --configuration "$CONFIGURATION" \
    --runtime       "$RUNTIME" \
    --self-contained "$SELF_CONTAINED" \
    -p:EnableWindowsTargeting=true \
    -p:PublishSingleFile=true \
    -p:IncludeNativeLibrariesForSelfExtract=true \
    -p:DebugType=embedded \
    -p:PublishReadyToRun=false \
    --output "$DIST_DIR"

EXE="$DIST_DIR/AWSMFALogin.exe"
if [[ ! -f "$EXE" ]]; then
    echo "Error: expected $EXE was not produced." >&2
    exit 1
fi

SIZE="$(du -sh "$EXE" | cut -f1)"
echo ""
echo "Built: $EXE  ($SIZE)"
echo "Copy AWSMFALogin.exe to Windows and double-click to run."
echo "The app lives in the system tray — right- or left-click the icon near the clock."
