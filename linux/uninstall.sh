#!/usr/bin/env bash
# Compatibility entry point; install.sh owns the complete uninstall flow.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
exec "$SCRIPT_DIR/install.sh" --uninstall
