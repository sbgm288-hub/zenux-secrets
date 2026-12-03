// Claude Code PostToolUse hook.
// Scans tool OUTPUT for secrets (e.g. a key echoed back by a command or API),
// records an OUTPUT_INTERCEPTED event, issues a vault token for the leaked
// value, and replaces recognized plaintext in the model-facing output while
// preserving its JSON shape. The tool has already run, so this protects the
// next model step; it cannot undo side effects or erase upstream telemetry.

import * as fs from 'fs'
import { findSecrets, maskSecret } from './lib/patterns'
import * as vault from './lib/vault'
import { append, newEvent } from './lib/audit'
import { wasTokenizedByZenux } from './lib/tokenized-files'

// Same budget as the PreToolUse hooks (#96). See znxr-hook.ts readStdin for why the timer
// must be cleared: a pending timer keeps Node's event loop alive, so leaving it set cost a
// flat ~2.1s on EVERY tool call even though the hook itself finishes in ~100ms (#203).
const STDIN_TIMEOUT_MS = 8000

function readStdin(): Promise<string> {
  return new Promise(resolve => {
    let data = ''
    let done = false
    const finish = () => { if (done) return; done = true; clearTimeout(t); resolve(data) }
    const t = setTimeout(finish, STDIN_TIMEOUT_MS)
    process.stdin.setEncoding('utf8')
    process.stdin.on('data', c => (data += c))
    process.stdin.on('end', finish)
    process.stdin.on('error', finish)
  })
}

// #196: did this call leave ZNXR_ tokens sitting in one of the user's files?
//
// The user's own processes — npm run dev, a systemd unit, a Docker build — do not go
// through the egress proxy, so they read the token verbatim and fail to authenticate with
// no hint that Zenux caused it. That unexplained 401 is the single most likely reason
// someone uninstalls. The agent is right here at the moment it happens, so it is the one
// surface that can say so before the user goes looking.
//
// Two questions, and BOTH have to be yes (#261). Does the file still hold a token — so a
// file the user already restored says nothing. And did Zenux put it there — so a file that
// merely MENTIONS a token (documentation, a fixture, this repo's own landing copy) does not
// make the product claim it rewrote something it never touched. The content test alone fired
// on `Read`, a tool that writes nothing and one the PreToolUse gate deliberately exempts.
//
// Authorship comes from lib/tokenized-files, the same definition /api/status and the
// dashboard use, so the three surfaces cannot disagree about which files are affected.
// Size-capped and fully guarded: this runs on every tool call and must never be the reason
// a hook fails.
const TOKEN_IN_FILE = /ZNXR_[0-9a-f]{24}/
const MAX_CHECK_BYTES = 1_000_000

function tokenizedTarget(input: unknown): string | null {
  try {
    if (!input || typeof input !== 'object') return null
    const i = input as Record<string, unknown>
    const p = [i.file_path, i.notebook_path, i.path, i.filePath]
      .find(x => typeof x === 'string' && x.length > 0) as string | undefined
    if (!p) return null
    const st = fs.statSync(p)
    if (!st.isFile() || st.size > MAX_CHECK_BYTES) return null
    // Cheap test first: the audit read only happens for a file that actually holds a token,
    // which keeps it off the common tool call entirely.
    if (!TOKEN_IN_FILE.test(fs.readFileSync(p, 'utf8'))) return null
    return wasTokenizedByZenux(p) ? p : null
  } catch { return null }
}

type RedactionStats = { count: number; types: Set<string>; vaultFailures: number }

// Rewrite string leaves rather than JSON.stringify()-ing the whole response and trying to
// reconstruct it afterwards. PostToolUse requires updatedToolOutput to match the native tool
// response shape; losing fields such as stderr/interrupted makes Claude Code ignore the
// replacement and deliver the original plaintext instead (#269).
//
// Object.fromEntries is deliberate: assigning an attacker-controlled "__proto__" key to a
// normal object can mutate its prototype. Hook input is untrusted tool output.
function redactOutput(
  value: unknown,
  issue: (m: ReturnType<typeof findSecrets>[number]) => string,
  stats: RedactionStats,
): unknown {
  if (typeof value === 'string') {
    const matches = findSecrets(value)
    if (matches.length === 0) return value
    const replacements = matches.map(m => {
      stats.count++
      stats.types.add(m.type)
      let token = ''
      try { token = issue(m) } catch { /* fail closed below */ }
      if (!token) stats.vaultFailures++
      // Tool output is not the user's source material, so fail CLOSED here: if the vault
      // cannot seal a detected credential, replace it with an explicit inert marker rather
      // than leaking the raw value to the model or silently deleting it.
      return { m, token: token || '[ZENUX_REDACTION_FAILED]' }
    })
    let out = value
    // Matches are non-overlapping and ordered by position. Replace from the end so earlier
    // offsets remain valid, including when one credential appears more than once.
    for (let i = replacements.length - 1; i >= 0; i--) {
      const { m, token } = replacements[i]
      out = out.slice(0, m.start) + token + out.slice(m.end)
    }
    return out
  }
  if (Array.isArray(value)) return value.map(v => redactOutput(v, issue, stats))
  if (value && typeof value === 'object') {
    return Object.fromEntries(Object.entries(value as Record<string, unknown>)
      .map(([k, v]) => [k, redactOutput(v, issue, stats)]))
  }
  return value
}

async function main() {
  const raw = await readStdin()
  let payload: any
  try { payload = JSON.parse(raw) } catch { process.stdout.write('{}'); return }

  const tool: string = payload.tool_name || payload.tool || ''
  const output = payload.tool_response ?? payload.tool_output ?? payload.output ?? ''

  // #196: this must be evaluated even when the OUTPUT is clean — a tokenized file write is
  // precisely the case where the output has no secret in it, which is why nothing was ever
  // said about it before.
  const tokenizedFile = tokenizedTarget(payload.tool_input ?? payload.toolInput)
  const fileNote = tokenizedFile
    ? `Zenux replaced the credential(s) in ${tokenizedFile} with ZNXR_ tokens, so the plaintext never reached disk. `
      + `Any program that reads this file directly — npm run dev, a systemd unit, a Docker build — gets an inert token and will fail to authenticate. `
      + `Tell the user, and that they can put the real values back with: zenux restore --all`
    : ''

  // #196: additionalContext goes to the MODEL, which then may or may not pass it on. The one
  // thing the user must not have to learn from a 401 is that Zenux caused the 401, so say it
  // to them directly. systemMessage is displayed by Claude Code itself and does not depend on
  // the model choosing to relay it.
  const fileWarning = tokenizedFile
    ? `Zenux: ${tokenizedFile} now holds a ZNXR_ token, not the real credential. Your own processes will fail to authenticate against it — run \`zenux restore --all\` to put the real values back.`
    : ''
  const withWarning = (o: Record<string, unknown>) => (fileWarning ? { ...o, systemMessage: fileWarning } : o)

  const project = (payload.cwd ? String(payload.cwd) : '').split(/[\\/]/).filter(Boolean).pop() || ''
  const stats: RedactionStats = { count: 0, types: new Set<string>(), vaultFailures: 0 }
  const redactedOutput = redactOutput(output, m => {
    const preview = maskSecret(m.value)
    const secretLength = m.value.length
    // The DETECTOR's canonical host only (#195) — never intendedHost().
    //
    // intendedHost() falls back to "the one URL co-located in the text", which exists only to
    // give host-less tokens a destination. On PreToolUse that text is the agent's own command.
    // Here it is tool OUTPUT: a fetched web page, an MCP result, a file an attacker planted.
    // A single attacker-chosen URL in that output would hand them the binding — #93 one layer
    // over — and because issue() now treats a host as authoritative and never re-points it,
    // that binding would be permanent. A detector's own host (api.anthropic.com for an
    // Anthropic key) is a property of the credential, not of the surrounding text, so it is
    // safe. Host-less detectors stay host-less and bind by TOFU at the proxy, as before.
    const token = vault.issue(m.value, m.type, m.host ?? null, {
      preview, secretLength, caughtVia: tool, field: 'output', project,
    })
    try {
      append(newEvent({ event: token ? 'OUTPUT_INTERCEPTED' : 'HOOK_ERROR', tool,
        secretType: m.type, token: token || undefined, preview, secretLength,
        field: 'output', project,
        meta: token ? undefined : 'credential redacted from tool output but vault could not seal it' }))
    } catch { /* output still fails closed */ }
    return token
  }, stats)

  if (stats.count === 0) {
    process.stdout.write(fileNote
      ? JSON.stringify(withWarning({ hookSpecificOutput: { hookEventName: 'PostToolUse', additionalContext: fileNote } }))
      : '{}')
    return
  }

  const context = `Zenux tokenized ${stats.count - stats.vaultFailures} secret(s) in this tool output (${[...stats.types].join(', ')})`
    + (stats.vaultFailures ? ` and fail-closed redacted ${stats.vaultFailures} credential(s) the vault could not seal` : '')
    + '. Use the ZNXR_ token(s), not the raw value.'
    + (fileNote ? ' ' + fileNote : '')

  // Codex intentionally does not support Claude's updatedToolOutput. Its documented safe
  // path is to block the completed result: Codex then withholds the original result from the
  // model and substitutes our reason. Include only the recursively sanitized value.
  if (process.env.ZNXR_HOOK_CLIENT === 'codex') {
    process.stdout.write(JSON.stringify(withWarning({
      decision: 'block',
      reason: `${context}\nSanitized tool output:\n${typeof redactedOutput === 'string' ? redactedOutput : JSON.stringify(redactedOutput)}`,
      hookSpecificOutput: { hookEventName: 'PostToolUse', additionalContext: context },
    })))
    return
  }

  process.stdout.write(JSON.stringify(withWarning({
    hookSpecificOutput: {
      hookEventName: 'PostToolUse',
      updatedToolOutput: redactedOutput,
      additionalContext: context,
    },
  })))
}

main().catch(() => process.stdout.write('{}'))
