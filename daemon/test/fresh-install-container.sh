#!/usr/bin/env bash
# #257 — be the user. A clean environment with no Zenux, no ~/.zenux, no pre-wired hooks,
# no plugin, and none of the context the person who built it carries around.
#
# Runs inside a container so the host's working install (and its :14323 daemon) is never
# touched. The installer dir is mounted read-only at /mnt, so `file://` gives install.sh the
# tarball AND its sibling .sha256 — the checksum step is exercised for real, not skipped.
#
# NOT part of `daemon/test/run.ts`: it needs Docker and it installs a whole product, which is
# the opposite of what a hermetic tranche should do. Run it by hand after building a tarball
# and before deploying one — it is the only check that answers "can a stranger get from the
# install command to seeing that it protected them", which a green suite does not.
#
#   bash apps/installer/build-tarball.sh
#   docker run --rm -i \
#     -v "$PWD/apps/installer:/mnt:ro" \
#     -v "$PWD/daemon/test/fresh-install-container.sh:/fresh-env.sh:ro" \
#     -e HOME=/root -w /root node:20 bash /fresh-env.sh
#
# Expect: no systemd --user in a container, so the connector takes its detached-spawn
# fallback (#258). That is a supported path, not a failure.
set -uo pipefail

step() { printf '\n=== %s ===\n' "$*"; }
FAILED=0
ok()   { printf '  PASS  %s\n' "$*"; }
bad()  { printf '  FAIL  %s\n' "$*"; FAILED=1; }

step "0. what this machine has before anything runs"
ls -a "$HOME" 2>/dev/null | head
[ -d "$HOME/.zenux" ] && bad "~/.zenux already exists — not a clean environment" || ok "no ~/.zenux"
[ -d "$HOME/.claude" ] && bad "~/.claude already exists — not a clean environment" || ok "no ~/.claude"
command -v zenux >/dev/null 2>&1 && bad "zenux already on PATH" || ok "zenux not on PATH"

step "3. install it (the client's one command, against the bundle we are about to ship)"
ZENUX_TARBALL_URL="file:///mnt/zenux-daemon.tgz" bash /mnt/install.sh
rc=$?
[ $rc -eq 0 ] && ok "installer exited 0" || bad "installer exited $rc"

export PATH="$HOME/.local/bin:$PATH"

step "4. is the thing it promised actually there?"
command -v zenux >/dev/null 2>&1 && ok "zenux is on PATH at $(command -v zenux)" || bad "zenux is NOT on PATH after install"
[ -f "$HOME/.claude/settings.json" ] && ok "Claude Code hooks file written" || bad "no hooks file written"
echo "--- hooks the installer wired ---"
node -e 'const s=require(process.env.HOME+"/.claude/settings.json");for(const k of["PreToolUse","PostToolUse","UserPromptSubmit"])console.log(k+":",JSON.stringify((s.hooks?.[k]||[]).map(h=>h.hooks.map(x=>x.command).join(","))))' 2>&1

step "5-8. zenux verify — the product proving itself on a stranger's machine"
zenux verify 2>&1 | tee /tmp/verify.out
grep -qE '^\s+(PASS|FAIL)' /tmp/verify.out || bad "verify printed no verdict line"
tail -1 /tmp/verify.out | grep -q FAIL && bad "verify reported FAIL" || ok "verify reported PASS"
printf '  the literal last line a client sees: %s\n' "$(grep -E 'checks passed|did NOT pass' /tmp/verify.out | tail -1 | sed 's/^ *//')"

step "9. does the dashboard's own API agree?"
curl -fsS -m 5 -H 'Host: 127.0.0.1' http://127.0.0.1:14323/api/status 2>/dev/null \
  | node -e 'let d="";process.stdin.on("data",c=>d+=c).on("end",()=>{const s=JSON.parse(d);console.log(JSON.stringify({vault:s.vault?.entries??s.entries,proxy:s.proxy,hooks:s.hooks,tokenizedFiles:s.tokenizedFiles},null,1))})' \
  && ok "daemon answers /api/status" || bad "daemon did not answer /api/status"

step "10. one secret, one row — the #242 doubling check on a single-wiring install"
# The canary is minted HERE, inside the container, and never exists on the host — a literal
# written from the authoring session would be tokenized by the host's own hook before it
# reached the file, and the container's vault has never seen that token.
CANARY="sk-ant-api03-$(node -e 'process.stdout.write(require("crypto").randomBytes(24).toString("base64url").slice(0,48))')"
before=$(grep -c '"event":"INTERCEPTED"' "$HOME/.zenux/audit.jsonl" 2>/dev/null || echo 0)
node -e 'process.stdout.write(JSON.stringify({tool_name:"Write",tool_input:{file_path:"/tmp/probe.env",content:"ANTHROPIC_API_KEY="+process.argv[1]+"\n"}}))' "$CANARY" \
  | "$HOME/.zenux/bin/znxr-hook" > /tmp/hookout.json
after=$(grep -c '"event":"INTERCEPTED"' "$HOME/.zenux/audit.jsonl" 2>/dev/null || echo 0)
delta=$((after - before))
[ "$delta" -eq 1 ] && ok "exactly one audit row per secret (got $delta) — no double wiring" || bad "expected 1 audit row, got $delta"
grep -q 'ZNXR_' /tmp/hookout.json && ok "the hook returned a tokenized tool_input" || bad "the hook did not tokenize"
grep -q "$CANARY" /tmp/hookout.json && bad "the canary survived in the hook's own output" || ok "the canary is gone from what the tool would have received"
grep -qF "$CANARY" "$HOME/.zenux/audit.jsonl" "$HOME/.zenux/vault.db" 2>/dev/null \
  && bad "the raw secret is stored in the clear" || ok "the raw secret appears nowhere in audit.jsonl or vault.db"

step "#261 — the false claim a client would have seen on every Read"
printf 'docs mention ZNXR_a1b2c3d4e5f60718293a4b5c here\n' > /tmp/README.md
out=$(printf '{"tool_name":"Read","tool_input":{"file_path":"/tmp/README.md"},"tool_response":"ok"}' | node "$HOME/.zenux/bin/znxr-post-hook.js")
echo "  post-hook said: $out"
echo "$out" | grep -q 'systemMessage' && bad "still claims Zenux rewrote a file it never touched" || ok "silent on a file Zenux never wrote"

step "negative control — an exempt tool must come back untouched"
nc=$(printf '{"tool_name":"Grep","tool_input":{"pattern":"sk-ant-api03-[A-Za-z0-9]+"}}' | "$HOME/.zenux/bin/znxr-hook")
[ "$nc" = "{}" ] && ok "Grep is untouched ({}), so the test could have failed" || bad "Grep was rewritten: $nc"

printf '\n===== fresh-environment run: %s =====\n' "$([ $FAILED -eq 0 ] && echo PASS || echo FAIL)"
exit $FAILED
