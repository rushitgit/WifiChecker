#!/usr/bin/env bash
# AirSentinel — Installer
# Usage: bash install.sh

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
INSTALL_DIR="$HOME/.local/bin"
SCRIPT_SRC="$SCRIPT_DIR/airsentinel.py"
SCRIPT_DST="$INSTALL_DIR/airsentinel"

# ── Colours ─────────────────────────────────────────────────────────────────
RED='\033[0;31m'; GREEN='\033[0;32m'; CYAN='\033[0;36m'
YELLOW='\033[1;33m'; BOLD='\033[1m'; RESET='\033[0m'

banner() {
  printf "\n${CYAN}${BOLD}"
  printf "  █████╗ ██╗██████╗ ███████╗███████╗███╗   ██╗████████╗██╗███╗   ██╗███████╗██╗\n"
  printf " ██╔══██╗██║██╔══██╗██╔════╝██╔════╝████╗  ██║╚══██╔══╝██║████╗  ██║██╔════╝██║\n"
  printf " ███████║██║██████╔╝███████╗█████╗  ██╔██╗ ██║   ██║   ██║██╔██╗ ██║█████╗  ██║\n"
  printf " ██╔══██║██║██╔══██╗╚════██║██╔══╝  ██║╚██╗██║   ██║   ██║██║╚██╗██║██╔══╝  ██║\n"
  printf " ██║  ██║██║██║  ██║███████║███████╗██║ ╚████║   ██║   ██║██║ ╚████║███████╗███████╗\n"
  printf " ╚═╝  ╚═╝╚═╝╚═╝  ╚═╝╚══════╝╚══════╝╚═╝  ╚═══╝   ╚═╝   ╚═╝╚═╝  ╚═══╝╚══════╝╚══════╝\n"
  printf "${RESET}\n"
  printf "  ${BOLD}WiFi Security Scanner for macOS  •  Installer${RESET}\n\n"
}

info()    { printf "  ${CYAN}[*]${RESET} %s\n" "$1"; }
ok()      { printf "  ${GREEN}[✓]${RESET} %s\n" "$1"; }
warn()    { printf "  ${YELLOW}[!]${RESET} %s\n" "$1"; }
die()     { printf "  ${RED}[✗] %s${RESET}\n" "$1" >&2; exit 1; }

# ── Preflight ────────────────────────────────────────────────────────────────
banner

[[ "$(uname)" == "Darwin" ]] || die "AirSentinel requires macOS."
[[ -f "$SCRIPT_SRC" ]]       || die "airsentinel.py not found in $SCRIPT_DIR"

# Determine Python 3
PYTHON=""
for py in python3 python; do
  if command -v "$py" &>/dev/null && "$py" --version 2>&1 | grep -q "Python 3"; then
    PYTHON="$py"
    break
  fi
done
[[ -n "$PYTHON" ]] || die "Python 3 not found. Install it via: brew install python"

PY_VER=$("$PYTHON" -c "import sys; print(f'{sys.version_info.major}.{sys.version_info.minor}')")
info "Using Python $PY_VER ($PYTHON)"

# ── Install rich ─────────────────────────────────────────────────────────────
info "Installing Python dependency: rich"
"$PYTHON" -m pip install rich --quiet --upgrade
ok "rich installed"

# ── Copy script ──────────────────────────────────────────────────────────────
mkdir -p "$INSTALL_DIR"
cp "$SCRIPT_SRC" "$SCRIPT_DST"
chmod +x "$SCRIPT_DST"

# Patch shebang to use the detected Python
sed -i '' "1s|.*|#!$($PYTHON -c 'import sys; print(sys.executable)')|" "$SCRIPT_DST"
ok "Script installed to $SCRIPT_DST"

# ── PATH check ───────────────────────────────────────────────────────────────
SHELL_RC=""
case "$SHELL" in
  */zsh)  SHELL_RC="$HOME/.zshrc" ;;
  */bash) SHELL_RC="$HOME/.bashrc" ;;
esac

if ! echo "$PATH" | grep -q "$INSTALL_DIR"; then
  warn "$INSTALL_DIR is not in your PATH."
  if [[ -n "$SHELL_RC" ]]; then
    echo "" >> "$SHELL_RC"
    echo "# AirSentinel" >> "$SHELL_RC"
    echo "export PATH=\"\$HOME/.local/bin:\$PATH\"" >> "$SHELL_RC"
    ok "Added $INSTALL_DIR to PATH in $SHELL_RC"
    warn "Run: source $SHELL_RC  (or open a new terminal)"
  else
    warn "Add $INSTALL_DIR to your PATH manually."
  fi
fi

# ── LaunchAgent ──────────────────────────────────────────────────────────────
printf "\n"
read -rp "  [?] Install LaunchAgent (auto-scan on WiFi connect)? [Y/n] " yn
yn="${yn:-Y}"
if [[ "$yn" =~ ^[Yy]$ ]]; then
  "$PYTHON" "$SCRIPT_DST" --install
fi

# ── Done ─────────────────────────────────────────────────────────────────────
printf "\n"
printf "  ${GREEN}${BOLD}AirSentinel is ready!${RESET}\n\n"
printf "  Run a manual scan:          ${CYAN}airsentinel${RESET}\n"
printf "  View scan history:          ${CYAN}airsentinel --history${RESET}\n"
printf "  Remove LaunchAgent:         ${CYAN}airsentinel --uninstall${RESET}\n"
printf "  Scan with notifications:    ${CYAN}airsentinel --notify${RESET}\n\n"
