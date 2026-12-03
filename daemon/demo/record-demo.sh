#!/usr/bin/env bash
# ─────────────────────────────────────────────────────────────────────────────
#  Zenux — prepare (and rehearse) the recorded product demo.  #409
#
#  This script does NOT perform the demo. It puts the machine into the exact state the
#  recording starts from, prints the message to paste, and — with --rehearse — pushes the
#  synthetic credential through the REAL installed hooks so you know the path works before
#  the camera is on.
#
#  What it deliberately does NOT do:
#    * mint dashboard events (the browser must never call an endpoint that bypasses Zenux)
#    * touch vault.db or audit.jsonl by hand
#    * use, or ask you for, a real provider credential
#    * restart anything
#
#    bash demo/record-demo.sh              prepare, and print the prompt to paste
#    bash demo/record-demo.sh --rehearse   also drive the real installed hooks and assert
#    bash demo/record-demo.sh --copy       also put the message on the clipboard
#    bash demo/record-demo.sh --reset      only clear the demo project's .env
# ─────────────────────────────────────────────────────────────────────────────
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"     # daemon/
TSNODE="$HERE/node_modules/.bin/ts-node"
FIXTURE="$HERE/demo/fixtures/synthetic-credentials.ts"

# The project the agent will configure during the recording. An ordinary-looking directory
# name on purpose: nothing on screen should say "demo", because the whole claim is that this
# is what a normal session looks like.
PROJECT="${ZENUX_DEMO_PROJECT:-$HOME/anthropic-quickstart}"

c()   { printf '\033[%sm%s\033[0m' "$1" "$2"; }
head2(){ printf '\n%s\n' "$(c '1;36' "$1")"; }
ok()  { printf '  %s %s\n' "$(c '1;32' '✓')" "$1"; }
bad() { printf '  %s %s\n' "$(c '1;31' '✗')" "$1"; }

# Same reason as demo/zenux-demo.sh: a fresh clone has no node_modules, and falling through to
# bare `npx ts-node` can silently resolve an unpinned, incompatible ts-node/typescript off the
# machine's global install (#190). Install the pinned devDependency once instead.
if [ ! -x "$TSNODE" ]; then
  echo "[zenux] daemon/node_modules missing — running npm install..." >&2
  ( cd "$HERE" && npm install --no-audit --no-fund ) \
    || { echo "[zenux] npm install failed — install Node/npm and re-run" >&2; exit 1; }
fi

reset_project() {
  mkdir -p "$PROJECT"
  rm -f "$PROJECT/.env"
  ok "cleared $PROJECT/.env  (the recording writes it from scratch)"
}

has_flag() { for a in "$@"; do [ "$a" = "$FLAG" ] && return 0; done; return 1; }

FLAG=--reset
if has_flag "$@"; then
  head2 "Reset"
  reset_project
  exit 0
fi

# ── 1. is the product actually up? ──────────────────────────────────────────
head2 "1. Zenux state"
STATUS_JSON="$(curl -fsS -m 3 "http://127.0.0.1:14323/api/status" 2>/dev/null || true)"
if [ -z "$STATUS_JSON" ]; then
  bad "the daemon is not answering on 127.0.0.1:14323 — start it before recording"
  echo "     systemctl --user start zenux-daemon"
  exit 1
fi
# Reuse the product's own classifier rather than re-deriving "protected" here. Two answers to
# the same question is how a demo script and a shipped command end up disagreeing on camera.
STATE="$(printf '%s' "$STATUS_JSON" | node -e '
  let s="";process.stdin.on("data",d=>s+=d).on("end",()=>{
    const st=JSON.parse(s);
    const gate=st.gate||{};
    let out="PROTECTED";
    if (gate.applicable && !gate.ok) out="NOT PROTECTED";
    else if (!st.hooks) out="NOT PROTECTED";
    else if (!st.vault || (st.vaultIntegrity&&st.vaultIntegrity.error)) out="DEGRADED";
    else if (!st.proxy) out="DEGRADED";
    process.stdout.write(out);
  })')"
if [ "$STATE" != "PROTECTED" ]; then
  bad "zenux status would print: $STATE — fix that before recording"
  echo "     run: zenux status --verbose"
  exit 1
fi
ok "zenux status will print: ZENUX STATUS: PROTECTED"

# ── 2. clean starting state ─────────────────────────────────────────────────
head2 "2. Starting state"
reset_project

# ── 3. rehearse against the real installed hooks ────────────────────────────
FLAG=--rehearse
if has_flag "$@"; then
  head2 "3. Rehearsal — the REAL installed hooks, in a throwaway vault"
  BIN="$HOME/.zenux/bin"
  if [ ! -x "$BIN/znxr-hook" ] || [ ! -f "$BIN/znxr-prompt-hook.js" ]; then
    bad "no installed bundle at $BIN — the rehearsal drives the shipped hooks, not source"
    exit 1
  fi
  SANDBOX="$(mktemp -d /tmp/zenux-rehearse.XXXXXX)"
  trap 'rm -rf "$SANDBOX"' EXIT

  # Payloads are built by node from the fixture, never interpolated into this shell script —
  # so no contiguous credential shape is ever an argv of a command, and this file stays clean
  # for a secret scanner (and for Zenux's own hooks, which would otherwise tokenize it).
  "$TSNODE" --transpile-only -e "
    const fs = require('fs')
    const { DEMO_CREDENTIAL, demoPrompt } = require('$FIXTURE')
    const v = DEMO_CREDENTIAL.value()
    fs.writeFileSync('$SANDBOX/pre.json', JSON.stringify({
      hook_event_name: 'PreToolUse', session_id: 'rehearsal', cwd: '$PROJECT',
      tool_name: 'Bash', tool_input: { command: 'printf \"ANTHROPIC_API_KEY=' + v + '\\\\n\" > .env' },
    }))
    fs.writeFileSync('$SANDBOX/prompt.json', JSON.stringify({
      hook_event_name: 'UserPromptSubmit', session_id: 'rehearsal', cwd: '$PROJECT', prompt: demoPrompt(),
    }))
    fs.writeFileSync('$SANDBOX/len', String(v.length))
  "

  PRE_OUT="$(ZENUX_DIR="$SANDBOX/vault" "$BIN/znxr-hook" < "$SANDBOX/pre.json")"
  PROMPT_OUT="$(ZENUX_DIR="$SANDBOX/vault" node "$BIN/znxr-prompt-hook.js" < "$SANDBOX/prompt.json")"

  # Assert on the hook OUTPUT inside node, so the raw value is never echoed to a terminal and
  # never becomes an argv. One process prints the findings AND sets the exit status — a second
  # pass would re-run the assertions and could disagree with what was just printed.
  if ! PRE_OUT="$PRE_OUT" PROMPT_OUT="$PROMPT_OUT" "$TSNODE" --transpile-only -e "
    const fs = require('fs')
    const { DEMO_CREDENTIAL } = require('$FIXTURE')
    const v = DEMO_CREDENTIAL.value()
    const pre = JSON.parse(process.env.PRE_OUT || '{}')
    const prompt = JSON.parse(process.env.PROMPT_OUT || '{}')
    const cmd = pre?.hookSpecificOutput?.updatedInput?.command || ''
    const reason = prompt.reason || ''
    const tok = (cmd.match(/ZNXR_[0-9a-f]+/) || [])[0] || ''
    const saved = (reason.match(/\\S*blocked-prompts\\/\\S+/) || [])[0] || ''
    let savedBody = ''
    try { savedBody = fs.readFileSync(saved, 'utf8') } catch {}

    const checks = [
      [!cmd.includes(v),            'PreToolUse: the raw credential is gone from the tool input'],
      [!!tok,                       'PreToolUse: the tool input is rewritten to a ZNXR_ token (' + (tok || 'none') + ' — a SANDBOX token; the recording uses the one below)'],
      [prompt.decision === 'block', 'UserPromptSubmit: the message is blocked before the model reads it'],
      [!!reason && !reason.includes(v), 'the refusal carries the masked value and the token, never the credential'],
      [!!savedBody && !savedBody.includes(v), 'the saved message holds the token — paste it back to continue'],
    ]
    let bad = 0
    for (const [ok, msg] of checks) {
      console.log('  ' + (ok ? '\\x1b[1;32m✓\\x1b[0m' : '\\x1b[1;31m✗\\x1b[0m') + ' ' + msg)
      if (!ok) bad++
    }
    process.exit(bad === 0 ? 0 : 1)
  "; then
    bad "rehearsal FAILED — do not record"
    exit 1
  fi
fi

# ── 4. the token this machine will show ─────────────────────────────────────
head2 "4. The token you will see on camera"
# The vault token is a deterministic HMAC under THIS machine's vault.key, so it never changes
# here — which is what makes the demo rehearsable and why it is worth printing in advance. The
# rehearsal above ran in a throwaway ZENUX_DIR with a different key, so its token is not this
# one. vault.issue() is idempotent and writes no audit row, so asking for it costs nothing and
# adds no noise to the feed you are about to record.
REAL_TOKEN="$("$TSNODE" --transpile-only -e "
  const { DEMO_CREDENTIAL } = require('$FIXTURE')
  const vault = require('$HERE/lib/vault')
  process.stdout.write(vault.issue(DEMO_CREDENTIAL.value(), DEMO_CREDENTIAL.type, DEMO_CREDENTIAL.boundHost, {
    preview: require('$HERE/lib/patterns').maskSecret(DEMO_CREDENTIAL.value()),
    secretLength: DEMO_CREDENTIAL.value().length,
  }) || '')
" 2>/dev/null)"
if [ -n "$REAL_TOKEN" ]; then
  ok "$REAL_TOKEN   (bound to api.anthropic.com — the same value every run on this machine)"
else
  bad "could not read the vault — the recording will still work, the token just is not known in advance"
fi

# ── 5. what to paste ────────────────────────────────────────────────────────
head2 "5. Paste this into Claude Code (beat 2 of the recording)"
echo
"$TSNODE" --transpile-only "$FIXTURE" --prompt | sed 's/^/    /'
echo

# Copying beats retyping on camera, and it keeps the credential off the recording's scrollback
# twice over. Best-effort: a headless box has no clipboard and that is not an error.
for arg in "$@"; do
  if [ "$arg" = "--copy" ]; then
    if command -v wl-copy >/dev/null 2>&1; then
      "$TSNODE" --transpile-only "$FIXTURE" --prompt | wl-copy && ok "copied to the clipboard (wl-copy)"
    elif command -v xclip >/dev/null 2>&1; then
      # xclip forks a process that OWNS the selection until someone else claims it, and it
      # inherits this shell's stdout/stderr — so without the redirect this script never returns
      # (measured: a 2-minute hang, not a slow copy). >/dev/null 2>&1 lets it detach cleanly.
      "$TSNODE" --transpile-only "$FIXTURE" --prompt | xclip -selection clipboard >/dev/null 2>&1 && ok "copied to the clipboard (xclip)"
    else
      bad "no wl-copy or xclip on PATH — copy it from above"
    fi
  fi
done
printf '  %s\n' "$(c '0;90' 'The credential above is a hash of two public strings — see demo/fixtures/synthetic-credentials.ts.')"
printf '  %s\n' "$(c '0;90' 'It is not a provider-issued key and cannot authenticate to anything.')"

head2 "6. The rest of the recording"
cat <<'EOS'
    beat 1   zenux status
    beat 2   paste the message above into Claude Code   -> Zenux blocks it, shows  <masked>  ->  ZNXR_…
    beat 3   cat the saved message the refusal names, paste it back
             -> the agent writes the .env
    beat 4   cat ~/anthropic-quickstart/.env            -> ANTHROPIC_API_KEY=ZNXR_…
    beat 5   http://127.0.0.1:14323                     -> the events are already there, live
EOS
echo
