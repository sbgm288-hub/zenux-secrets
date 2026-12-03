#!/usr/bin/env bash
# Zenux — connect Claude Code (CLI) on macOS / Linux.
# Run in a NORMAL terminal (not inside a Claude Code session):
#   curl -fsSL https://zenux-secrets.vercel.app/zenux-cli.sh | bash
# Downloads the self-contained daemon bundle (plain Node — no npm install),
# then wires the Claude Code hooks and starts the local daemon + dashboard.
# Safe to re-run.
set -euo pipefail

[ -n "${CLAUDECODE:-}" ] && { echo "[zenux] Run this in a normal terminal, not inside Claude Code." >&2; exit 1; }
for c in node curl tar; do command -v "$c" >/dev/null 2>&1 || { echo "[zenux] $c is required" >&2; exit 1; }; done
NODE_MAJOR="$(node -p 'process.versions.node.split(".")[0]' 2>/dev/null || echo 0)"
[ "$NODE_MAJOR" -ge 18 ] 2>/dev/null || { echo "[zenux] Node 18+ is required (found $(node -v 2>/dev/null || echo none)). Install a newer Node (https://nodejs.org) and re-run." >&2; exit 1; }

# --- BEGIN RETIRED-LINE GUARD (#414) ---
# Zenux 0.4.x was a broker-based EVALUATION line. It installs a root-owned privileged broker
# under /usr/lib/zenux plus a system service, and only its own uninstaller knows how to remove
# them. This 0.3.0 bundle ships no broker component and no privileged uninstaller, and it
# activates by replacing $BIN wholesale — so installing over 0.4.x would strip away the only
# thing that can remove the root-owned half and leave it running: a mixed install.
#
# Refuse instead, and refuse HERE — before the first mkdir, chmod, download or temp file, so a
# refused machine is byte-for-byte unchanged. Detection is read-only and never uses sudo.
#
# Every probe is an EXACT path that only 0.4.x ever creates. Nothing is matched by substring,
# so an unrelated file whose name merely contains "broker" cannot block a normal install.
# Extracted verbatim by daemon/test/installer-retired-line-guard.ts, which requires this block
# to be byte-identical across install.sh and zenux-cli.sh — keep any edit in sync.
guard_bin="${ZENUX_DIR:-$HOME/.zenux}/bin"
retired=""
if [ -f "$guard_bin/VERSION" ]; then
  guard_v="$(tr -d '[:space:]' < "$guard_bin/VERSION" 2>/dev/null || true)"
  case "$guard_v" in
    0.4.*) retired="$retired
  installed version $guard_v in $guard_bin" ;;
  esac
fi
for guard_p in \
  "$guard_bin/zenux-broker-linux-amd64" \
  "$guard_bin/zenux-broker-linux-arm64" \
  "$guard_bin/zenux-system-install" \
  "$guard_bin/zenux-system-uninstall" \
  "$guard_bin/zenux-broker.service" \
  /usr/lib/zenux/zenux-broker \
  /usr/lib/zenux/zenux-system-uninstall \
  /etc/systemd/system/zenux-broker.service \
  /usr/lib/systemd/system/zenux-broker.service \
  /lib/systemd/system/zenux-broker.service
do
  if [ -e "$guard_p" ]; then
    retired="$retired
  $guard_p"
  fi
done
if [ -n "$retired" ]; then
  {
    echo "[zenux] Existing Zenux 0.4.x installation detected."
    echo "[zenux] Zenux 0.3.0 will not install over the retired broker-based line"
    echo "[zenux] because that could leave privileged components behind."
    echo "[zenux]"
    echo "[zenux] Detected:$retired"
    echo "[zenux]"
    echo "[zenux] Remove the existing 0.4.x installation first, then run this installer again."
    echo "[zenux] Its own uninstaller is the only one that removes the root-owned broker:"
    echo "[zenux]"
    echo "[zenux]     zenux uninstall"
    echo "[zenux]"
    echo "[zenux] and if zenux is not on your PATH:"
    echo "[zenux]"
    echo "[zenux]     bash \"$guard_bin/zenux\" uninstall"
    echo "[zenux]"
    echo "[zenux] Nothing on this machine was changed."
  } >&2
  exit 1
fi
# --- END RETIRED-LINE GUARD (#414) ---

echo "[zenux] Zenux is open source under the MIT License."

BASE="${ZENUX_DIR:-$HOME/.zenux}"
[ -n "$BASE" ] && [ "${BASE#/}" != "$BASE" ] || { echo "[zenux] ZENUX_DIR must be an absolute, dedicated Zenux directory" >&2; exit 1; }
[ "$BASE" != "/" ] && [ "$BASE" != "$HOME" ] || { echo "[zenux] refusing unsafe install root: $BASE" >&2; exit 1; }
mkdir -p "$BASE"
BASE="$(cd -P -- "$BASE" && pwd)"
BIN="$BASE/bin"

# A custom directory is allowed, but Zenux never takes ownership of an unrelated `bin`.
# Existing installs are identified by the connector they contain; fresh locations must be
# visibly dedicated to Zenux. This prevents ZENUX_DIR=/usr/local (or similar) from replacing
# an entire system/user bin directory.
[ ! -L "$BIN" ] || { echo "[zenux] refusing symlinked install directory: $BIN" >&2; exit 1; }
if [ -e "$BIN" ]; then
  [ -d "$BIN" ] && [ -f "$BIN/znxr-connect.js" ] || { echo "[zenux] refusing to replace non-Zenux directory: $BIN" >&2; exit 1; }
else
  base_name="$(basename "$BASE" | tr '[:upper:]' '[:lower:]')"
  case "$base_name" in *zenux*) ;; *) echo "[zenux] fresh ZENUX_DIR must be a dedicated path whose name contains 'zenux': $BASE" >&2; exit 1;; esac
fi
chmod 700 "$BASE"

URL="${ZENUX_TARBALL_URL:-https://zenux-secrets.vercel.app/zenux-daemon.tgz}"
tmp="$(mktemp -d)"
stage="$BASE/.bin.install.$$"
backup="$BASE/.bin.backup.$$"
cleanup() { rm -rf -- "$tmp" "$stage"; }
trap cleanup EXIT HUP INT TERM
[ ! -e "$stage" ] && [ ! -e "$backup" ] || { echo "[zenux] temporary install path already exists; refusing" >&2; exit 1; }

echo "[zenux] downloading daemon bundle..."
curl -fsSL "$URL" -o "$tmp/z.tgz" || { echo "[zenux] download failed: $URL" >&2; exit 1; }

# --- BEGIN CHECKSUM VERIFY (#98) ---
# Verify the downloaded bundle against its published SHA-256 before extracting anything.
# This defends against post-deploy tampering / CDN cache poisoning — not a compromised
# origin, since the hash is served from the same host (see SECURITY.md for the honest
# trust-model writeup). Fails closed: no checksum, no match, no extraction. Extracted
# verbatim by daemon/test/installer-checksum.ts, which requires this block to be
# byte-identical across install.sh and zenux-cli.sh — keep any edit in sync.
if command -v sha256sum >/dev/null 2>&1; then SHA_CMD="sha256sum"
elif command -v shasum >/dev/null 2>&1; then SHA_CMD="shasum -a 256"
else echo "[zenux] no sha256sum/shasum available — cannot verify bundle integrity" >&2; exit 1
fi
curl -fsSL "$URL.sha256" -o "$tmp/z.tgz.sha256" || { echo "[zenux] failed to fetch checksum: $URL.sha256" >&2; exit 1; }
expected="$(awk '{print $1}' "$tmp/z.tgz.sha256")"
actual="$($SHA_CMD "$tmp/z.tgz" | awk '{print $1}')"
[ -n "$expected" ] && [ "$actual" = "$expected" ] || { echo "[zenux] checksum mismatch — downloaded bundle does not match published SHA-256, aborting" >&2; exit 1; }
echo "[zenux] checksum verified"
# --- END CHECKSUM VERIFY (#98) ---

mkdir -m 700 "$stage"
tar -xzf "$tmp/z.tgz" -C "$stage" || { echo "[zenux] extract failed" >&2; exit 1; }
[ -f "$stage/znxr-connect.js" ] || { echo "[zenux] bundle incomplete (no znxr-connect.js)" >&2; exit 1; }
[ -f "$stage/SHA256SUMS" ] || { echo "[zenux] bundle incomplete (no internal manifest)" >&2; exit 1; }
(cd "$stage" && $SHA_CMD -c SHA256SUMS >/dev/null) || { echo "[zenux] internal bundle manifest mismatch" >&2; exit 1; }

# Activate by directory rename, never by clearing BIN/* in place. A failed move restores the
# old known-Zenux directory; a connector failure keeps the backup for manual recovery.
had_old=0
if [ -d "$BIN" ]; then mv -- "$BIN" "$backup"; had_old=1; fi
if ! mv -- "$stage" "$BIN"; then
  [ "$had_old" -eq 0 ] || mv -- "$backup" "$BIN"
  echo "[zenux] could not activate the verified bundle; previous install restored" >&2
  exit 1
fi

# The connector wires hooks, installs autostart, launches the daemon, and verifies
# it actually answers — printing its own status and exiting non-zero on failure
# (which aborts here thanks to `set -e`).
if node "$BIN/znxr-connect.js"; then
  [ "$had_old" -eq 0 ] || rm -rf -- "$backup"
else
  echo "[zenux] connector failed after bundle activation" >&2
  [ "$had_old" -eq 0 ] || echo "[zenux] previous bundle retained for recovery at: $backup" >&2
  exit 1
fi
