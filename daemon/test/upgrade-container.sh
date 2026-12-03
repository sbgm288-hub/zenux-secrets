#!/usr/bin/env bash
# Upgrade path — an existing install, then a new artifact installed over it.
#
# NOT part of daemon/test/run.ts: it needs Docker and TWO built tarballs, which is the opposite
# of what a hermetic tranche should be. Run it by hand before any release, alongside
# fresh-install-container.sh — that one answers "can a stranger install this", this one answers
# "does a redeploy break the customers who already have it", and they are different questions.
#
#   docker run --rm -i \
#     -v "$OLD_DIR:/old:ro" -v "$NEW_DIR:/new:ro" \
#     -v "$PWD/daemon/test/upgrade-container.sh:/u.sh:ro" \
#     -e HOME=/root -w /root node:24 bash /u.sh
#
# where each dir holds zenux-daemon.tgz, its .sha256, and install.sh.
#
# It earned its place immediately: the first run reported "version now: 0.2.2" upgrading from
# 0.2.4 — a version DOWNGRADE for every existing customer, because main's package.json had never
# been bumped past the number the shipped build already used. Nothing else in the suite looks at
# two builds at once, so nothing else could have caught it.
set -uo pipefail
export PATH="$HOME/.local/bin:$PATH"
P=0; F=0
ok(){ printf '  PASS  %s\n' "$*"; P=$((P+1)); }
bad(){ printf '  FAIL  %s\n' "$*"; F=$((F+1)); }

# OLD is whatever the PREVIOUS shipped artifact is, resolved from history by the caller — not
# a fixed version. It was 0.2.4 when this harness was written, and the 0.2.4-specific
# assertions below have been made conditional so the harness keeps testing the real upgrade
# rather than the one it was born with.
OLD_VERSION="$(tar -xOzf /old/zenux-daemon.tgz ./VERSION 2>/dev/null | tr -d '\n')"
OLD_VERSION="${OLD_VERSION:-unknown}"
echo "=== 1. install the PREVIOUS shipped build ($OLD_VERSION) ==="
ZENUX_TARBALL_URL="file:///old/zenux-daemon.tgz" bash /old/install.sh >/tmp/i1.log 2>&1
[ $? -eq 0 ] && ok "$OLD_VERSION installed" || { bad "$OLD_VERSION install failed"; tail -3 /tmp/i1.log; }
echo "  version: $(cat "$HOME/.zenux/bin/VERSION" 2>/dev/null)"
if ls "$HOME/.zenux/bin/znxr-cli.js" >/dev/null 2>&1; then
  OLD_HAD_CLI_JS=1; ok "$OLD_VERSION ships znxr-cli.js — the upgrade must remove it"
else
  OLD_HAD_CLI_JS=0
  printf '  ....  %s does not ship znxr-cli.js, so the cleanup check below is NOT APPLICABLE\n' "$OLD_VERSION"
fi

# Real state a customer would have: a vault with entries, and tokens in their files.
S="s""k-ant-api03-$(node -e 'process.stdout.write(require("crypto").randomBytes(24).toString("hex"))')"
node -e 'process.stdout.write(JSON.stringify({tool_name:"Write",tool_input:{file_path:"/tmp/user.env",content:"KEY="+process.argv[1]},session_id:"up"}))' "$S" \
  | "$HOME/.zenux/bin/znxr-hook" > /tmp/pre.json 2>/dev/null
TOKEN=$(grep -o 'ZNXR_[0-9a-f]\{24\}' /tmp/pre.json | head -1)
[ -n "$TOKEN" ] && ok "a credential was tokenized under $OLD_VERSION (token in the user's file)" || bad "$OLD_VERSION did not tokenize"
VAULT_BEFORE=$(grep -c '"token": "ZNXR_' "$HOME/.zenux/vault.db" 2>/dev/null || echo 0)
KEY_BEFORE=$(sha256sum "$HOME/.zenux/vault.key" | cut -c1-16)

echo
echo "=== 2. install the NEW build over it (what a redeploy does to an existing customer) ==="
ZENUX_TARBALL_URL="file:///new/zenux-daemon.tgz" bash /new/install.sh >/tmp/i2.log 2>&1
[ $? -eq 0 ] && ok "upgrade installer exited 0" || { bad "upgrade installer failed"; tail -5 /tmp/i2.log; }
echo "  version now: $(cat "$HOME/.zenux/bin/VERSION" 2>/dev/null)"

echo
echo "=== 3. did the upgrade preserve the customer's vault? ==="
[ "$(sha256sum "$HOME/.zenux/vault.key" | cut -c1-16)" = "$KEY_BEFORE" ] \
  && ok "vault.key is unchanged — existing tokens still resolvable" \
  || bad "vault.key CHANGED — every existing ZNXR_ token is now dead"
V_AFTER=$(grep -c '"token": "ZNXR_' "$HOME/.zenux/vault.db" 2>/dev/null || echo 0)
[ "$V_AFTER" -ge "$VAULT_BEFORE" ] && ok "vault entries preserved ($VAULT_BEFORE -> $V_AFTER)" \
  || bad "vault entries LOST ($VAULT_BEFORE -> $V_AFTER)"
grep -q "$TOKEN" "$HOME/.zenux/vault.db" 2>/dev/null \
  && ok "the token already sitting in the user's file is still in the vault" \
  || bad "the pre-upgrade token is GONE from the vault"

echo
echo "=== 4. is the upgraded install coherent, or half-and-half? ==="
command -v zenux >/dev/null 2>&1 && ok "zenux is on PATH at $(command -v zenux)" || bad "zenux vanished from PATH"
if [ "$OLD_HAD_CLI_JS" -eq 0 ]; then
  printf '  ....  cleanup of znxr-cli.js NOT APPLICABLE (%s never shipped it)\n' "$OLD_VERSION"
elif [ -f "$HOME/.zenux/bin/znxr-cli.js" ]; then
  bad "znxr-cli.js from $OLD_VERSION SURVIVED the upgrade — stale file from the old CLI mechanism"
else
  ok "the old znxr-cli.js was cleaned up"
fi
zenux verify > /tmp/v.out 2>&1
grep -qE "checks passed" /tmp/v.out && ok "zenux verify runs after the upgrade" || bad "zenux verify broke after upgrade"
tail -2 /tmp/v.out | sed 's/^/    /'

echo
echo "=== 5. do the NEW protections work on the upgraded install? ==="
S2="s""k-ant-api03-$(node -e 'process.stdout.write(require("crypto").randomBytes(24).toString("hex"))')"
ZW=$(node -e 'const s=process.argv[1];process.stdout.write(s.slice(0,20)+"​"+s.slice(20))' "$S2")
node -e 'process.stdout.write(JSON.stringify({tool_name:"Write",tool_input:{file_path:"/tmp/zw.env",content:"K="+process.argv[1]},session_id:"up"}))' "$ZW" \
  | "$HOME/.zenux/bin/znxr-hook" > /tmp/zw.json 2>/dev/null
grep -q 'ZNXR_' /tmp/zw.json && ok "#206 zero-width evasion is caught on the upgraded install" || bad "#206 fix not active after upgrade"
node -e 'process.stdout.write("{not json")' | "$HOME/.zenux/bin/znxr-hook" > /tmp/lo.json 2>/dev/null
grep -q 'systemMessage' /tmp/lo.json && ok "#205 fail-open is loud on the upgraded install" || bad "#205 fix not active after upgrade"

printf '\n===== upgrade: %d pass, %d fail =====\n' "$P" "$F"
exit $F
