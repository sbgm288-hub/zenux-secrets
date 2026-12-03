#!/usr/bin/env bash
# Zenux — uninstall on macOS / Linux. Run in a NORMAL terminal (not inside Claude Code).
# Fetch it from https://zenux-secrets.vercel.app/uninstall.sh and run it with bash.
# Stops the daemon, removes the Zenux hooks (your other hooks are kept), and removes
# the local CA from the system trust store (prints the privileged command to review —
# it never elevates on its own). Pass --purge to also delete the installed bundle.
# Safe to re-run.
set -euo pipefail

[ -n "${CLAUDECODE:-}" ] && { echo "[zenux] Run this in a normal terminal, not inside Claude Code." >&2; exit 1; }
command -v node >/dev/null 2>&1 || { echo "[zenux] node is required" >&2; exit 1; }

BIN="${ZENUX_DIR:-$HOME/.zenux}/bin"
UNINSTALL_JS="$BIN/znxr-uninstall.js"

if [ -f "$UNINSTALL_JS" ]; then
  node "$UNINSTALL_JS" "$@"
else
  # Fallback if the bundle is already gone: best-effort daemon stop.
  echo "[zenux] no installed bundle at $UNINSTALL_JS — best-effort cleanup" >&2
  if command -v systemctl >/dev/null 2>&1; then
    systemctl --user stop zenux-daemon.service 2>/dev/null || true
    systemctl --user disable zenux-daemon.service 2>/dev/null || true
    rm -f "$HOME/.config/systemd/user/zenux-daemon.service" 2>/dev/null || true
    systemctl --user daemon-reload 2>/dev/null || true
  fi
  echo "[zenux] remove the Zenux hook entries manually from ~/.claude/settings.json and ~/.claude/settings.local.json"
  # If the CA was trusted system-wide, leaving it in the trust store is a standing MITM
  # capability — print the EXACT removal command (we never auto-sudo) and how to verify.
  SYS_CA="/usr/local/share/ca-certificates/zenux-local-ca.crt"
  if [ -f "$SYS_CA" ]; then
    echo "[zenux] the Zenux CA is still trusted system-wide. Remove it (review, then run):"
    echo ""
    echo "        sudo rm -f $SYS_CA && sudo update-ca-certificates --fresh"
    echo ""
    echo "[zenux] verify it's gone:  ! grep -rl 'Zenux Local CA' /etc/ssl/certs 2>/dev/null && echo removed"
  else
    echo "[zenux] no system-wide Zenux CA found in the trust store — nothing to remove."
  fi
fi
