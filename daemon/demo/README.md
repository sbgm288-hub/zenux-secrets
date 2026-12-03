# Zenux — demos

Three, and they answer different questions. Run all of them from `daemon/`.

## 0. `record-demo.sh` — prepare (and rehearse) the RECORDED product demo  (#409)

This one does not perform a demo. It puts the machine into the exact state the ~30-second
screen recording starts from, prints the message to paste, and — with `--rehearse` — pushes the
synthetic credential through the **real installed hooks** so you know the path works before the
camera is on.

```bash
bash demo/record-demo.sh --rehearse --copy
```

- `--rehearse` drives `~/.zenux/bin/znxr-hook` and `znxr-prompt-hook.js` (the shipped binaries,
  not source) in a throwaway `ZENUX_DIR`, and asserts the raw credential is gone from the tool
  input, the message is blocked, the refusal carries only the mask and the token, and the saved
  copy of the message holds the token.
- `--copy` puts the message on the clipboard so you paste rather than retype on camera.
- `--reset` just clears the demo project's `.env`.

The credential is `demo/fixtures/synthetic-credentials.ts` — **derived**, not stored: an
HMAC-SHA-512 of two public strings written out in that file. That makes its synthetic origin
something a reader can recompute rather than something a comment asserts, and it makes the
value (and therefore the `ZNXR_` token on your machine) identical on every run, which is what
makes the demo rehearsable. It matches the real Anthropic prefix, character set and length,
because a placeholder the detector rejects would prove nothing.

**What the recording shows, in order.** Beat 1: `zenux status` prints `ZENUX STATUS: PROTECTED`.
Beat 2: an ordinary "set up this project" message containing the credential is pasted into
Claude Code, and the UserPromptSubmit hook refuses it — the masked value and the `ZNXR_` token
are on screen, and the model never read the message. Beat 3: `cat` the saved copy the refusal
names and paste it back; the agent writes the `.env`. Beat 4: `cat ~/anthropic-quickstart/.env`
shows `ANTHROPIC_API_KEY=ZNXR_…`. Beat 5: `http://127.0.0.1:14323` already has the events —
they arrived over the WebSocket while you were working, with no refresh.

Nothing in that flow is staged: no seeded rows, no `/demo-event` endpoint, no edited vault. The
browser only ever displays what the real hooks wrote to the real audit log.

---

Two more demos, two more jobs.

## 1. `zenux-prod-demo.ts` — the REAL production proof (show this to a client)

Runs the actual product end to end: the real vault issues a real host-bound token, and a
real `curl` goes through the real MITM egress proxy under the real `znxr-launch` wrapper.
You watch the **same token** resolve to the real credential at its bound provider host, and
stay a **dead token** (`REFUSED_HOST_MISMATCH`) when sent to an attacker host — then the real
audit log confirms it, tokens only, no raw secret. Nothing is mocked or narrated-over.

```bash
cd daemon
npx ts-node --transpile-only demo/zenux-prod-demo.ts        # ~human speed, for screen-share
DEMO_SPEED=0 npx ts-node --transpile-only demo/zenux-prod-demo.ts   # instant, for a quick check
```

**Why it's credible to a client:** it runs in an isolated throwaway `ZENUX_DIR`, uses two
loopback origins (no external traffic), and reproduces on any machine — including a fresh
cloud VM the client picks. The block you see is the proxy actually refusing, not an animation.

**How to present it:**
- Best: run it **live on a screen-share** so the client watches it execute in real time. That's
  what makes it "real" rather than "trust me."
- To leave a recording: `asciinema rec zenux.cast -c "npx ts-node --transpile-only demo/zenux-prod-demo.ts"`
  then share the `.cast` (or upload to asciinema.org). Even better, run it on a VM the client can log into.

**Honest notes (say these — they build trust):**
- The loopback origins use the local CA, so the demo sets `ZNXR_TRUST_LOCAL_UPSTREAM=1` — the
  same opt-in the egress e2e test uses. It only affects which CA the proxy trusts for the demo
  origin; it does **not** touch the host-binding logic being proven. Production never sets it.
- This proves the **egress guarantee** (host-bound resolution). For the **hiding** half (secrets
  swapped before the agent sees them), see demo #2, or the interactive session below (never
  `claude -p` — see "Fullest proof" for why).

## 2. `zenux-demo.sh`: watch a secret get hidden
Sends the PreToolUse hook's TypeScript source (`daemon/znxr-hook.ts`) the same JSON that Claude Code
sends, and prints the result: a secret inside a Bash command becomes a `ZNXR_` token before the
command runs, while harmless commands go through unchanged. It uses a throwaway vault. Installs
actually run a Go port of this hook (CLI) or a prebuilt bundle (plugin), not this source file
(#470); to exercise the installed binary, run `record-demo.sh --rehearse` instead.

```bash
bash demo/zenux-demo.sh
```

## Fullest proof: a real agent in the loop

For the most convincing "it works in production," run a real, **interactive** Claude Code
session (in a **clean, standalone terminal**, not nested inside another Claude session — nested
runs inherit the parent session id), restarted after install so the hooks are loaded, with
Zenux installed. Do **not** use `claude -p` for this: it runs no PreToolUse hooks at all (CLAUDE.md
"Hard-won facts", #193), so it cannot exercise the exact surface this demo is meant to prove —
on a screen-share that's either a raw credential landing in `.env` in front of the client, or a
false "pass" nobody can actually stand behind.

Use the repo's own *Validate live* procedure instead — three **separate** messages/calls in the
session, because the PreToolUse hook fires before the command in the same call runs (a baseline
taken inside the acting call would already include the row it's meant to be the baseline for):

```bash
# 1 — baseline, before the client sees anything written
wc -l < ~/.zenux/audit.jsonl

# 2 — act. A literal credential here is tokenized before bash runs; that IS the proof.
# Deliberately no `cat` in this call: `cat`'s own output is a second thing PostToolUse can
# sanitize after the fact, so a `cat` here could show a clean token on screen even when
# PreToolUse never ran and the raw key is already sitting on disk. Check the file, not a
# display of the file.
d=$(mktemp -d); printf 'ANTHROPIC_API_KEY=sk-ant-api03-<a test key>\n' > "$d/.env"

# 3 — confirm: the ON-DISK file holds a token (not the key), the new audit row is the
# PreToolUse one (INTERCEPTED — not the after-the-fact PostToolUse OUTPUT_INTERCEPTED,
# which fires even when the secret already made it to disk), and the raw value is nowhere.
grep -o 'ANTHROPIC_API_KEY=\S*' "$d/.env"           # must show ZNXR_..., never sk-ant-...
wc -l < ~/.zenux/audit.jsonl                        # exactly +1 (per active wiring)
tail -1 ~/.zenux/audit.jsonl | grep -o '"event":"[A-Z_]*"'   # must be "event":"INTERCEPTED"
grep -c '<the raw secret>' ~/.zenux/audit.jsonl ~/.zenux/vault.db "$d/.env"   # must be 0, 0, 0
```

Expected: call 3's first line shows `.env` holds a `ZNXR_` token, never the key; the audit row
is `INTERCEPTED` (proving PreToolUse caught it before the write, not PostToolUse cleaning up
after); and the raw value has zero matches in the audit log, the vault, and the file itself.
Then open `http://127.0.0.1:14323` — the event appears live on the dashboard. That sequence,
screen-shared,
is the strongest single proof: a real agent, a real interception, a real audit trail.
