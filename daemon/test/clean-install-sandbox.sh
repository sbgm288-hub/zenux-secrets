#!/usr/bin/env bash
# #411 — be a new customer, on a machine that has never seen Zenux, without a container.
#
# `fresh-install-container.sh` is the better harness and stays the one CI should run, but it
# needs a usable Docker daemon. Where Docker needs sudo (as on this workstation) that is a
# privileged action taken purely to run a test, so this gives the same evidence with an
# isolated HOME instead of an isolated kernel namespace.
#
# WHAT MAKES IT A REAL TEST, not a rehearsal against files that already exist:
#   * it runs the EXACT bytes of apps/installer/install.sh — the file the website's install
#     command downloads — not a paraphrase of it;
#   * it downloads the EXACT apps/installer/zenux-daemon.tgz that would be published, over
#     curl, and the installer verifies the published .sha256 and then the bundle's own internal
#     SHA256SUMS. `file://` gives curl both the tarball and its sibling checksum, so the
#     integrity steps run for real rather than being skipped;
#   * HOME points at a throwaway directory, so the hooks it wires, the vault it creates and the
#     PATH shim it installs are all fresh — nothing on the host is read or reused.
#
# WHAT IS ISOLATED, AND WHY (each of these could otherwise damage the working install):
#   * HOME            -> sandbox. `os.homedir()` follows $HOME, so ~/.zenux, ~/.claude and
#                        ~/.local/bin all land inside the sandbox.
#   * ZNXR_PORT       -> 24323, ZNXR_PROXY_PORT -> 24322. The host daemon owns 14323/14322 and
#                        two daemons on one port is a confusing failure, not a finding.
#   * systemctl       -> hidden from PATH. The connector's unit name is FIXED
#                        (`zenux-daemon.service`), so `systemctl --user enable/restart` from a
#                        sandbox could disturb the host's real unit. Hiding it makes
#                        hasCmd('systemctl') false and the connector takes its documented
#                        detached-spawn fallback (#258) — a supported path, and the same one
#                        the container harness exercises, since containers have no user bus.
#
# The one thing it does NOT prove is the CDN hop: whether zenux-secrets.vercel.app is serving
# these bytes. That is a deployment fact, not a repository fact, and it is checked separately.
#
#   bash apps/installer/build-tarball.sh          # or use the committed artifact
#   bash daemon/test/clean-install-sandbox.sh
set -uo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
INSTALLER="$ROOT/apps/installer"
PORT=24323
PROXY_PORT=24322

FAILED=0

# Captured BEFORE the sandbox does anything, so step 10 can tell "we broke the host install"
# apart from "there was no host install" — the difference between a defect and a CI runner.
HOST_DAEMON_BEFORE=0
HOST_UNIT_BEFORE=0
curl -fsS -m 3 http://127.0.0.1:14323/api/status >/dev/null 2>&1 && HOST_DAEMON_BEFORE=1
systemctl --user is-active zenux-daemon >/dev/null 2>&1 && HOST_UNIT_BEFORE=1
step() { printf '\n=== %s ===\n' "$*"; }
ok()   { printf '  PASS  %s\n' "$*"; }
bad()  { printf '  FAIL  %s\n' "$*"; FAILED=1; }

SANDBOX="$(mktemp -d /tmp/zenux-clean-install.XXXXXX)"
cleanup() {
  # Kill only what this sandbox started: match the daemon by its sandboxed bin path.
  pkill -f "$SANDBOX/.zenux/bin/znxr-daemon.js" 2>/dev/null
  sleep 0.3
  rm -rf -- "$SANDBOX"
}
trap cleanup EXIT HUP INT TERM

# A PATH with systemctl removed. Built by shadowing rather than by editing PATH entries, so a
# systemctl anywhere on PATH is covered.
SHIM="$SANDBOX/shim"
mkdir -p "$SHIM"
printf '#!/bin/sh\nexit 127\n' > "$SHIM/systemctl"
chmod +x "$SHIM/systemctl"

step "0. the sandbox has never seen Zenux"
[ -d "$SANDBOX/.zenux" ]  && bad "sandbox already has .zenux"  || ok "no ~/.zenux"
[ -d "$SANDBOX/.claude" ] && bad "sandbox already has .claude" || ok "no ~/.claude"
ok "sandbox: $SANDBOX"

step "1. the artifact a customer would download"
[ -f "$INSTALLER/zenux-daemon.tgz" ] || { bad "no tarball built"; exit 1; }
ARTIFACT_SHA="$(sha256sum "$INSTALLER/zenux-daemon.tgz" | awk '{print $1}')"
PUBLISHED_SHA="$(awk '{print $1}' "$INSTALLER/zenux-daemon.tgz.sha256")"
[ "$ARTIFACT_SHA" = "$PUBLISHED_SHA" ] \
  && ok "tarball matches its published .sha256  ($ARTIFACT_SHA)" \
  || bad "tarball does NOT match its .sha256 — the installer would refuse it"

# #415: LIVE mode. Unset (the default, and what the suite runs) this whole block is skipped and
# the test stays hermetic. Set it to a deployed origin and the sandbox stops trusting the
# working tree: it downloads the INSTALLER over curl and lets that installer resolve its own
# published tarball URL, so the CDN hop the header disclaims is actually exercised.
#   ZENUX_LIVE_ORIGIN=https://zenux-secrets.vercel.app bash daemon/test/clean-install-sandbox.sh
LIVE="${ZENUX_LIVE_ORIGIN:-}"
INSTALL_SCRIPT="$INSTALLER/install.sh"
if [ -n "$LIVE" ]; then
  step "1b. the LIVE public origin ($LIVE)"
  LIVE_SHA="$(curl -fsS -m 30 "$LIVE/zenux-daemon.tgz.sha256" 2>/dev/null | awk '{print $1}')"
  [ "$LIVE_SHA" = "$ARTIFACT_SHA" ] \
    && ok "live published .sha256 matches the audited artifact  ($LIVE_SHA)" \
    || bad "live published .sha256 is $LIVE_SHA, audited artifact is $ARTIFACT_SHA"

  LIVE_BYTES="$(curl -fsSL -m 300 "$LIVE/zenux-daemon.tgz" 2>/dev/null | sha256sum | awk '{print $1}')"
  [ "$LIVE_BYTES" = "$ARTIFACT_SHA" ] \
    && ok "live tarball BYTES match the audited artifact" \
    || bad "live tarball bytes are $LIVE_BYTES, audited artifact is $ARTIFACT_SHA"

  LIVE_VERSION="$(curl -fsS -m 30 "$LIVE/VERSION" 2>/dev/null | tr -d '[:space:]')"
  LOCAL_VERSION="$(tr -d '[:space:]' < "$INSTALLER/VERSION")"
  [ "$LIVE_VERSION" = "$LOCAL_VERSION" ] \
    && ok "live /VERSION is $LIVE_VERSION" \
    || bad "live /VERSION is $LIVE_VERSION, this tree ships $LOCAL_VERSION"

  # The customer never runs the repo's copy — they pipe the published one into bash.
  INSTALL_SCRIPT="$SANDBOX/zenux-cli.sh"
  curl -fsS -m 60 "$LIVE/zenux-cli.sh" -o "$INSTALL_SCRIPT" || { bad "could not fetch $LIVE/zenux-cli.sh"; exit 1; }
  if cmp -s "$INSTALL_SCRIPT" "$INSTALLER/zenux-cli.sh"; then
    ok "live zenux-cli.sh is byte-identical to the audited local file"
  else
    bad "live zenux-cli.sh DIFFERS from the audited local file"
  fi
  ok "installing with the LIVE installer, resolving its own published tarball URL"
fi

step "2. run the customer's install command (the real install.sh, over curl)"
# Local mode pins the tarball at the working tree. Live mode passes NO override, so the
# installer resolves the published URL compiled into it — that is the whole point of #415.
if [ -n "$LIVE" ]; then TARBALL_ENV=(); else TARBALL_ENV=(ZENUX_TARBALL_URL="file://$INSTALLER/zenux-daemon.tgz"); fi
env -i \
  HOME="$SANDBOX" \
  PATH="$SHIM:/usr/local/bin:/usr/bin:/bin" \
  ZENUX_DIR="$SANDBOX/.zenux" \
  ZNXR_PORT="$PORT" \
  ZNXR_PROXY_PORT="$PROXY_PORT" \
  "${TARBALL_ENV[@]}" \
  bash "$INSTALL_SCRIPT"
rc=$?
[ $rc -eq 0 ] && ok "installer exited 0" || bad "installer exited $rc"

ZBIN="$SANDBOX/.local/bin/zenux"
[ -x "$ZBIN" ] && ok "zenux is on the customer's PATH ($ZBIN)" || bad "no zenux shim installed"

zx() { env HOME="$SANDBOX" PATH="$SHIM:/usr/local/bin:/usr/bin:/bin" ZENUX_DIR="$SANDBOX/.zenux" ZNXR_PORT="$PORT" bash "$ZBIN" "$@"; }

step "3. zenux version"
VER="$(zx version 2>&1 | head -1)"
printf '  %s\n' "$VER"
# The expected version is the source of truth (daemon/package.json), not a literal that goes
# stale on the next release (it read 0.3.0 after the 0.3.1 bump).
WANT="$(node -p "require('$ROOT/daemon/package.json').version")"
case "$VER" in *" $WANT") ok "reports $WANT" ;; *) bad "does NOT report $WANT" ;; esac

step "4. zenux status"
# The connector starts the daemon itself; give the listener a moment to bind.
for _ in 1 2 3 4 5 6 7 8 9 10; do
  curl -fsS -m 2 "http://127.0.0.1:$PORT/api/status" >/dev/null 2>&1 && break
  sleep 0.5
done
STATUS="$(zx status 2>&1)"
printf '%s\n' "$STATUS" | sed 's/^/  /'
case "$STATUS" in
  "ZENUX STATUS: PROTECTED"*) ok "PROTECTED on a fresh install with no broker present" ;;
  *) bad "did not report PROTECTED" ;;
esac

step "5. no privileged broker was installed or required"
[ -e /usr/lib/zenux/zenux-broker ] && bad "a broker exists on this host" || ok "no /usr/lib/zenux/zenux-broker anywhere"
ls "$SANDBOX/.zenux/bin" | grep -qiE 'broker|system-install|cosign' \
  && bad "the installed bundle carries 0.4.x components" \
  || ok "the installed bundle carries no broker component"

step "6. Claude Code hooks are wired in the sandbox"
HOOKS="$SANDBOX/.claude/settings.json"
if [ -f "$HOOKS" ]; then
  grep -q 'znxr-hook' "$HOOKS" && ok "PreToolUse hook wired" || bad "no znxr-hook in settings.json"
  grep -q 'znxr-prompt-hook' "$HOOKS" && ok "UserPromptSubmit hook wired" || bad "no prompt hook wired"
else
  bad "no $HOOKS written"
fi

step "7. a synthetic credential hits the freshly-installed hook"
# Built by node from the committed fixture so no credential shape is ever an argv, and driven
# through the binary this install just wrote — not the host's.
node -e "
  const fs=require('fs'),cp=require('child_process');
  const {execFileSync}=cp;
  const body=(l,n)=>{let o='';for(let r=0;o.length<n;r++)o+=require('crypto').createHmac('sha512','zenux.synthetic-credential-fixture').update(l+'#'+r).digest('base64url');return o.slice(0,n)};
  const v='sk-'+'ant-'+'api03-'+body('anthropic.api_key.v1',95);
  const payload=JSON.stringify({hook_event_name:'PreToolUse',session_id:'clean-install',cwd:'$SANDBOX',
    tool_name:'Bash',tool_input:{command:'printf \"ANTHROPIC_API_KEY='+v+'\\\\n\" > .env'}});
  const out=execFileSync('$SANDBOX/.zenux/bin/znxr-hook',[],{input:payload,encoding:'utf8',
    env:{...process.env,ZENUX_DIR:'$SANDBOX/.zenux',HOME:'$SANDBOX'}});
  const cmd=JSON.parse(out||'{}')?.hookSpecificOutput?.updatedInput?.command||'';
  const tok=(cmd.match(/ZNXR_[0-9a-f]+/)||[])[0];
  if(cmd.includes(v)) { console.log('  FAIL  the raw credential survived the hook'); process.exit(1) }
  if(!tok) { console.log('  FAIL  no ZNXR_ token produced'); process.exit(1) }
  console.log('  PASS  the raw credential is gone from the tool input');
  console.log('  PASS  a real ZNXR_ token was issued by the fresh vault: '+tok);
" || FAILED=1

step "8. the event reached the fresh daemon's live channel"
# `ws` comes from the repo's pinned devDependency; NODE_PATH is how a script outside daemon/
# resolves it without an unpinned `npx` install (CLAUDE.md's #190 trap).
NODE_PATH="$ROOT/daemon/node_modules" node -e "
  const WS = require('ws');
  const ws = new WS.WebSocket('ws://127.0.0.1:$PORT/ws');
  let done = false;
  ws.on('message', m => {
    if (done) return; done = true;
    const wire = String(m);
    let rows = []; try { rows = JSON.parse(wire) } catch {}
    const hit = Array.isArray(rows) && rows.some(r => r.event === 'INTERCEPTED' && /^ZNXR_/.test(r.token || ''));
    console.log(hit
      ? '  PASS  the interception is in the fresh daemon\'s live channel (' + rows.length + ' row(s))'
      : '  FAIL  the fresh daemon has no interception row');
    console.log(!/sk-ant-api03-[0-9A-Za-z_-]{24,}/.test(wire)
      ? '  PASS  the live channel carries no raw credential'
      : '  FAIL  a raw credential is present in the browser-facing payload');
    try { ws.close() } catch {}
    process.exit(hit ? 0 : 1);
  });
  ws.on('error', e => { console.log('  FAIL  WS error ' + e.message); process.exit(1) });
  setTimeout(() => { console.log('  FAIL  no frame from the fresh daemon'); process.exit(1) }, 8000);
" || FAILED=1

step "9. egress routing is live on a FRESH install (#380)"
# The defect this catches: the PreToolUse hook refuses to route without ca/ca.crt, and nothing
# created that file on a new install — the CA was only generated lazily by the proxy, which
# routing has to reach first. A brand-new customer therefore had NO egress mediation, silently,
# and `zenux status` said PROTECTED. Assert the file AND the behaviour, because either alone
# would have passed while the other was broken.
[ -f "$SANDBOX/.zenux/ca/ca.crt" ] \
  && ok "the CA the hook requires exists after install" \
  || bad "no ca/ca.crt after install — the hook will not route anything"

ROUTED="$(printf '{"tool_name":"Bash","tool_input":{"command":"curl -s https://api.example.com/v1"}}' \
  | env HOME="$SANDBOX" ZENUX_DIR="$SANDBOX/.zenux" "$SANDBOX/.zenux/bin/znxr-hook" 2>/dev/null)"
printf '%s' "$ROUTED" | grep -q 'ZNXR_EGRESS_ON=1' \
  && ok "a network command from the freshly-installed hook is routed through the boundary" \
  || bad "the freshly-installed hook did not route a network command"
printf '%s' "$(printf '{"tool_name":"Bash","tool_input":{"command":"ls -la"}}' \
  | env HOME="$SANDBOX" ZENUX_DIR="$SANDBOX/.zenux" "$SANDBOX/.zenux/bin/znxr-hook" 2>/dev/null)" \
  | grep -q 'ZNXR_EGRESS_ON=1' \
  && bad "an ordinary local command was routed — the predicate is too broad" \
  || ok "an ordinary local command is left alone"

step "10. the host install was not touched"
# "Did we disturb the host install" is only a question if there WAS one. On a developer machine
# there is, and this is the check that keeps the sandbox honest about isolation. On a CI runner
# there is no host daemon and no systemd --user session, so asserting either would fail for an
# environment reason and report it as a product defect — which is exactly what happened the
# first time this ran in nightly. Both states are captured BEFORE the sandbox runs (see
# HOST_DAEMON_BEFORE / HOST_UNIT_BEFORE at the top) and only checked when they were true.
if [ "$HOST_DAEMON_BEFORE" = 1 ]; then
  curl -fsS -m 3 http://127.0.0.1:14323/api/status >/dev/null 2>&1 \
    && ok "the host daemon on :14323 is still answering" \
    || bad "the host daemon is not answering — this test disturbed it"
else
  printf '  ....  NOT APPLICABLE: no host daemon was running before this test\n'
fi
if [ "$HOST_UNIT_BEFORE" = 1 ]; then
  systemctl --user is-active zenux-daemon >/dev/null 2>&1 \
    && ok "the host's zenux-daemon.service is still active" \
    || bad "the host's autostart unit was disturbed"
else
  printf '  ....  NOT APPLICABLE: no host autostart unit was active before this test\n'
fi

printf '\n=== %s ===\n' "$([ $FAILED -eq 0 ] && echo 'CLEAN INSTALL: PASS' || echo 'CLEAN INSTALL: FAIL')"
exit $FAILED
