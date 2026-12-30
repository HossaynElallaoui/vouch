#!/usr/bin/env bash
# Install vouch prerequisites + offensive tooling on Kali Linux (GUI VM or bare metal).
#
# Everything vouch runs stays LOCAL to this Kali host: pipeline adapters,
# OpenCode agents and MCP servers are launched as local subprocesses here --
# no SSH, no remote executor. Just run:
#   bash scripts/install-kali.sh [--with-opencode]
set -euo pipefail

WITH_OPENCODE=0
for arg in "$@"; do
  case "$arg" in
    --with-opencode) WITH_OPENCODE=1 ;;
    -h|--help)
      echo "usage: bash scripts/install-kali.sh [--with-opencode]"
      echo "  --with-opencode  also install the OpenCode CLI (~/.opencode/bin)"
      exit 0 ;;
    *) echo "unknown option: $arg (try --help)" >&2; exit 2 ;;
  esac
done

SUDO=""
if [ "$(id -u)" -ne 0 ]; then
  if command -v sudo >/dev/null 2>&1; then
    SUDO="sudo"
  else
    echo "error: run as root or install sudo first" >&2
    exit 1
  fi
fi

echo "==> apt-get update"
$SUDO apt-get update -y

fail_install() { echo "[$1]" >&2; }
ok()         { echo "    ok: $1"; }
warn()       { echo "    WARNING: $1" >&2; }

REQUIRED=(python3 git curl)
OPTIONAL=(nmap gobuster ffuf sqlmap nikto whatweb hydra john wordlists seclists)
# Some Kali releases ship the attacker wordlists as `seclists`, older ones as
# `wordlists`; the loop below tolerates either (warn-and-continue).

echo "==> required packages: ${REQUIRED[*]}"
if ! $SUDO apt-get install -y "${REQUIRED[@]}"; then
  echo "error: required packages failed to install (python3/git/curl)" >&2
  exit 1
fi
ok "python3 / git / curl installed"

echo "==> optional offensive tools: ${OPTIONAL[*]}"
for pkg in "${OPTIONAL[@]}"; do
  if $SUDO apt-get install -y "$pkg" >/dev/null 2>&1; then
    ok "$pkg"
  else
    warn "optional package '$pkg' unavailable in this Kali repo (skipped) -- pipeline stages using it will record blocked coverage instead"
  fi
done

if [ "$WITH_OPENCODE" -eq 1 ]; then
  echo "==> OpenCode CLI"
  if command -v opencode-cli >/dev/null 2>&1 || command -v opencode >/dev/null 2>&1; then
    ok "opencode already on PATH"
  elif [ -x "$HOME/.opencode/bin/opencode-cli" ] || [ -x "$HOME/.opencode/bin/opencode" ]; then
    ok "opencode already in ~/.opencode/bin"
  else
    # Official installer drops the binary in ~/.opencode/bin.
    if curl -fsSL https://opencode.ai/install | bash; then
      ok "opencode installed to ~/.opencode/bin (vouch discovers it there automatically)"
    else
      warn "opencode installer failed -- install manually later; vouch still runs command/vuln_intel stages without it"
    fi
  fi
fi

REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
echo
echo "Done. Next steps (all inside this Kali GUI -- no SSH needed):"
echo "  1. From a terminal in the repo root:  python3 vouch.py dashboard"
echo "     The dashboard opens in the Kali browser at http://127.0.0.1:8765"
echo "  2. Or copy scripts/vouch-dashboard.desktop to ~/Desktop (see scripts/README-kali.md)"
echo "     and launch 'Vouch Dashboard' from the Kali desktop."
echo "  3. Optional: point VulnMCP at a local Kali install via VOUCH_VULNMCP_CMD"
echo "     (see scripts/README-kali.md) so the intel stage + knowledge panel work."
echo "  Repo: $REPO_DIR"
