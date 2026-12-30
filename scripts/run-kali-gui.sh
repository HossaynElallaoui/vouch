#!/usr/bin/env bash
# Launch the vouch dashboard from the Kali GUI (desktop icon / terminal).
# Resolves the repo from this script's own location, so it works from anywhere.
# Extra args are forwarded:  scripts/run-kali-gui.sh --host 0.0.0.0 --no-open
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"

cd "$REPO_DIR"
exec python3 vouch.py dashboard "$@"
