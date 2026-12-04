// Claude Code UserPromptSubmit hook — the prompt boundary (#194).
//
// Everything else Zenux does guards the TOOL boundary: a secret is swapped for a token before
// Write/Bash/WebFetch runs, so it never reaches disk or the wire. None of that sees a
// credential the user PASTES INTO THE CHAT, and pasting is the most common way a secret meets
// an agent. Until this hook existed the product's pitch was wider than the product.
//
// The API here is narrower than PreToolUse. Claude Code's UserPromptSubmit contract has no
// `updatedPrompt` — verified against the shipped binary (2.1.226): the hook input is
// { session_id, transcript_path, cwd, prompt_id, permission_mode, hook_event_name, prompt,
// session_title } and the only outputs are `decision: "block"` (+ `reason`),
// `hookSpecificOutput.additionalContext`, and `systemMessage`. So a prompt cannot be rewritten
// in flight the way a tool input can. The choice is block it or let it through — and letting
// it through means the model reads the raw credential, which is the thing this exists to stop.
//
// So: BLOCK, and make the block recoverable. Blocking erases what the user typed, which would
// be an unacceptable trade on its own — a paragraph of context thrown away because it happened
// to contain one key. The secret is vaulted and the user's message is written back out with
// the secret already replaced by its token, at a path named in the refusal. Nothing is lost;
// the user pastes the saved file back.
//
// FAIL SAFE, matching the other hooks: on any error the prompt is allowed unchanged. Fail-open
// here means a secret reaches the model, which is worse than the tool-boundary equivalent — but
// a security tool that can wedge someone out of their own agent gets uninstalled, and a
// recorded blind spot is recoverable where a hang is not.
//
// #459: the record must not depend on the very thing most likely to be broken. The durable
// HOOK_ERROR row is written into ~/.zenux — the same directory whose unwritability is the most
// common reason a fail-open happens at all — so a HOOK_ERROR write is not a reliable signal on
// its own (#109's original guarantee, silently defeated by #266's own precondition). Mirrors
// znxr-hook.ts's degraded()/failOpen() (#266, #205): a `systemMessage`, rendered by Claude Code
// itself and requiring no filesystem, fires on every fail-open path alongside the best-effort
// audit row, so at least one of the two survives whatever broke the other.
//
// Node-only by design. The Go binary exists because PreToolUse fires on EVERY tool call, where
// 108ms of Node startup is a real tax; this fires once per user message with a 30s budget. One
// implementation means one detector, so it cannot drift from itself the way #122 drifted.

import * as fs from 'fs'
import * as os from 'os'
import * as path from 'path'
import { findSecrets, maskSecret, intendedHost } from './lib/patterns'
import * as vault from './lib/vault'
import { append, newEvent } from './lib/audit'

const DIR = process.env.ZENUX_DIR || path.join(os.homedir(), '.zenux')
const SAVED_DIR = path.join(DIR, 'blocked-prompts')

// 'block' (default) refuses the prompt so the model never reads the credential.
// 'warn' vaults and records it but lets the prompt through — for anyone who would rather
// have the audit trail than the interruption. It is NOT protection and says so.
const MODE = process.env.ZNXR_PROMPT_MODE === 'warn' ? 'warn' : 'block'

// Same budget as the other hooks (#96), and the same reason the timer must be cleared: a
// pending timer keeps Node's event loop alive, so leaving it set taxes every invocation (#203).
const STDIN_TIMEOUT_MS = 8000

// On the timeout path the producer is BY DEFINITION still holding stdin open (that's what
// timed out), so a live 'data' listener keeps process.stdin — and with it Node's event loop —
// alive after finish() resolves. Codex's own wiring gives this hook a 10s hard timeout
// (znxr-connect.ts's UserPromptSubmit entry); an 8s internal budget leaves only 2s of margin,
// and a process still running when that external timeout fires gets killed rather than having
// its already-written stdout consumed — so the #459 systemMessage this function exists to
// deliver is silently thrown away on exactly the path most likely to need it. Detach the
// listeners and pause the stream on every resolution, not just the happy one, so a decided
// readStdin() actually lets the process exit.
function readStdin(): Promise<{ data: string; timedOut: boolean }> {
  return new Promise(resolve => {
    let data = ''
    let done = false
    const onData = (c: string) => { data += c }
    const onEnd = () => finish(false)
    const onError = () => finish(false)
    function finish(timedOut: boolean) {
      if (done) return
      done = true
      clearTimeout(t)
      process.stdin.removeListener('data', onData)
      process.stdin.removeListener('end', onEnd)
      process.stdin.removeListener('error', onError)
      process.stdin.pause()
      resolve({ data, timedOut })
    }
    const t = setTimeout(() => finish(true), STDIN_TIMEOUT_MS)
    process.stdin.setEncoding('utf8')
    process.stdin.on('data', onData)
    process.stdin.on('end', onEnd)
    process.stdin.on('error', onError)
  })
}

function emitHookError(reason: string): void {
  try { append(newEvent({ event: 'HOOK_ERROR', tool: 'prompt', surface: 'cli', meta: reason })) } catch { /* fail safe */ }
}

// Allow the prompt through untouched, with nothing to say about it. Only the paths where
// nothing was detected (no prompt, no matches) land here — every degraded path uses failOpen
// below instead, so a scan that didn't happen is never indistinguishable from a clean one.
function allow(): void { process.stdout.write('{}') }

// The user-facing half of #459/#266. `systemMessage` is rendered by Claude Code itself, so it
// does not depend on the audit log or the dashboard — and a degraded gate is precisely the
// moment neither can be relied on. Still fails open: the prompt goes through, the user simply
// stops being told they are protected when they are not.
function degraded(reason: string): void {
  process.stdout.write(JSON.stringify({
    systemMessage: `Zenux did not scan this message for credentials — ${reason}`
      + '. The message was sent unscanned. Check that ~/.zenux exists and is writable, then run: zenux verify',
  }))
}

// Every fail-open path funnels through here so the durable record and the in-session warning
// cannot drift apart the way #109's HOOK_ERROR-only version did under exactly the fault it
// existed to catch (#459).
function failOpen(reason: string): void {
  emitHookError(reason) // durable record, best-effort
  degraded(reason)      // in-session warning, no filesystem required
}

// Fail closed on a credential the vault could not seal. The refusal carries no token and no
// part of the credential, and says why the message was not saved.
function blockUnsealed(count: number): void {
  emitHookError('prompt blocked: recognized credential(s) the vault could not seal')
  const plural = count === 1 ? '' : 's'
  const reason = `Zenux blocked this message: it contains ${count} credential${plural}, and the `
    + 'vault could not store them safely, so the model never received the message. It was not '
    + 'saved, because the copy would hold the raw credential. Remove the credential and send it '
    + 'again, or fix Zenux first: check that ~/.zenux is healthy and writable, then run: zenux verify'
  process.stdout.write(JSON.stringify({ decision: 'block', reason }))
}

/**
 * Write the user's message back to disk with each secret already replaced by its token, so a
 * blocked prompt costs a paste and not the whole message.
 *
 * Returns the path, or '' if it could not be written — in which case the refusal drops the
 * "your message was saved" line rather than pointing at a file that is not there. 0600 file
 * inside a 0700 directory: the tokenized copy carries no secret, but it does carry whatever
 * else the user was typing.
 */
function saveTokenizedPrompt(text: string): string {
  try {
    fs.mkdirSync(SAVED_DIR, { recursive: true, mode: 0o700 })
    fs.chmodSync(SAVED_DIR, 0o700) // mkdir's mode is a no-op on an existing dir (#123)
    const name = `${new Date().toISOString().replace(/[:.]/g, '-')}.txt`
    const file = path.join(SAVED_DIR, name)
    fs.writeFileSync(file, text, { mode: 0o600 })
    pruneSaved()
    return file
  } catch { return '' }
}

// Keep the last 50. These are the user's own words, so they are not deleted eagerly, but an
// unbounded directory of them is its own liability.
function pruneSaved(): void {
  try {
    const files = fs.readdirSync(SAVED_DIR).filter(f => f.endsWith('.txt')).sort()
    for (const f of files.slice(0, Math.max(0, files.length - 50))) {
      fs.rmSync(path.join(SAVED_DIR, f), { force: true })
    }
  } catch { /* pruning is housekeeping — never a reason to fail the hook */ }
}

interface Caught { type: string; token: string; preview: string }

function buildRefusal(caught: Caught[], savedPath: string): string {
  const lines: string[] = []
  const plural = caught.length > 1 ? 's' : ''
  lines.push(`Zenux blocked this message: it contains ${caught.length} credential${plural}, and a pasted credential goes straight into the model's context where nothing can take it back.`)
  lines.push('')
  lines.push('Vaulted and replaced:')
  for (const c of caught) lines.push(`  ${c.type}  ${c.preview}  ->  ${c.token}`)
  lines.push('')
  lines.push(`The token${plural} resolve${caught.length > 1 ? '' : 's'} to the real value only at the bound host, through the local proxy — so paste the token where you would have pasted the key and everything downstream still works.`)
  if (savedPath) {
    lines.push('')
    lines.push(`Your message was NOT lost. It is saved with the credential${plural} already swapped for the token${plural}:`)
    lines.push(`  ${savedPath}`)
    lines.push('Paste that back and send it.')
  }
  lines.push('')
  lines.push('To let prompts through and only record them instead, set ZNXR_PROMPT_MODE=warn (that is an audit trail, not protection).')
  return lines.join('\n')
}

async function main(): Promise<void> {
  const { data: raw, timedOut } = await readStdin()
  if (timedOut) {
    failOpen(`stdin read timed out (>${STDIN_TIMEOUT_MS / 1000}s)`)
    return
  }

  let payload: any
  try { payload = JSON.parse(raw) } catch {
    failOpen('stdin payload was not valid JSON')
    return
  }

  const prompt: string = typeof payload?.prompt === 'string' ? payload.prompt : ''
  if (!prompt) return allow()

  const session: string | undefined = payload.session_id || payload.sessionId || undefined
  const cwd: string = payload.cwd || ''
  const project = cwd ? path.basename(cwd) : undefined

  const matches = findSecrets(prompt)
  if (matches.length === 0) return allow()

  // Rebuild the message with tokens in place of secrets. Left-to-right over sorted matches,
  // the same walk znxr-hook uses on a tool-input string.
  const caught: Caught[] = []
  let out = ''
  let cursor = 0
  let unsealed = 0
  for (const m of matches) {
    const preview = maskSecret(m.value)
    // vault.issue THROWS on a present-but-unreadable vault (#209) and may return '' on other
    // refusals. Both mean the same thing here: this credential has no token.
    let token = ''
    try {
      token = vault.issue(m.value, m.type, intendedHost(prompt, m), {
        preview, secretLength: m.value.length, caughtVia: 'UserPromptSubmit', field: 'prompt', project,
      })
    } catch { token = '' }
    if (!token) { unsealed++; continue }
    out += prompt.slice(cursor, m.start) + token
    cursor = m.end
    caught.push({ type: m.type, token, preview })
    try {
      append(newEvent({
        event: 'PROMPT_INTERCEPTED', tool: 'UserPromptSubmit', secretType: m.type, token,
        preview, secretLength: m.value.length, field: 'prompt', project, session, surface: 'cli',
      }))
    } catch { /* fail safe */ }
  }
  out += prompt.slice(cursor)

  // A recognized credential the vault could not seal (#301's rule, applied to the prompt).
  // This used to fail OPEN, on the reasoning that blocking "protects nothing" without a token
  // to hand back. It does protect: a blocked prompt never reaches the model, and a credential
  // that reaches the model's context cannot be taken back. Found on a real Windows machine
  // whose ~/.zenux held an older SQLite vault: every Write/Bash call with a key was correctly
  // denied, while the same key pasted into the chat went straight through.
  // The message is NOT written back to disk here: with any match unsealed, the saved copy
  // would hold the raw credential. 'warn' mode keeps its documented let-it-through contract.
  if (unsealed > 0) {
    if (MODE === 'warn') {
      failOpen('secrets detected in the prompt but the vault could not seal them')
      return
    }
    blockUnsealed(matches.length)
    return
  }

  if (MODE === 'warn') {
    // Recorded, not protected. The model has already been handed the raw prompt by the time
    // this runs, so the context tells it what is in its own window and what to use instead.
    process.stdout.write(JSON.stringify({
      hookSpecificOutput: {
        hookEventName: 'UserPromptSubmit',
        additionalContext: `Zenux: this message contains ${caught.length} real credential(s), now vaulted as ${caught.map(c => c.token).join(', ')}. Use the token(s), never the raw value, and do not repeat the raw value back in any tool call or reply.`,
      },
      systemMessage: `Zenux vaulted ${caught.length} credential(s) from your message but did NOT block it (ZNXR_PROMPT_MODE=warn) — the model has read them.`,
    }))
    return
  }

  const savedPath = saveTokenizedPrompt(out)
  process.stdout.write(JSON.stringify({ decision: 'block', reason: buildRefusal(caught, savedPath) }))
}

main().catch(err => {
  failOpen(`prompt hook threw: ${(err as Error)?.name || 'error'}`)
})
