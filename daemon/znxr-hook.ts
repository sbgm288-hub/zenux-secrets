// Claude Code PreToolUse hook.
// Reads the tool-call payload on stdin, swaps any real secret in the tool input
// for a deterministic ZNXR_ token (stored in the local vault), records an
// INTERCEPTED event, and returns the modified input via hookSpecificOutput so
// Claude executes the tokenized version — never the real secret.
//
// FAIL SAFE: on any error we allow the call UNCHANGED and emit nothing. We never
// block the user's work, and we never pass through a half-tokenized input.

import * as path from 'path'
import { findSecrets, maskSecret, intendedHost } from './lib/patterns'
import { shouldScanInput } from './lib/hook-matchers'
import { parsePreservingNumbers } from './lib/json-preserve'
import * as vault from './lib/vault'
import { append, newEvent } from './lib/audit'
import { caCertPath } from './lib/ca'

// ── Auto-egress (issue #45) ──────────────────────────────────────────────────
// When we tokenize a secret in a Bash command, that command would otherwise send
// the ZNXR_ token to the real API and get a confusing 401. To make egress "just
// work" without sudo or a manual `znxr-launch` wrapper, we prepend the SAME
// env-scoped routing that znxr-launch uses — scoped to this one command — so its
// traffic flows through the local proxy (:14322), which resolves the token at the
// token's bound host. Env-scoped CA trust needs only the CA *file* (generated with
// no sudo); it touches no system trust store.
const PROXY_PORT = Number(process.env.ZNXR_PROXY_PORT || 14322)
const AUTO_EGRESS = process.env.ZNXR_AUTO_EGRESS !== '0'
const PROXY_MARKER = 'ZNXR_EGRESS_ON' // idempotency guard so we never double-prefix
// eslint-disable-next-line @typescript-eslint/no-var-requires
const { shouldRouteThroughZenux } = require('./lib/egress-route') as typeof import('./lib/egress-route')

// Build the shell prefix that routes ONE command's egress through the proxy. Returns
// '' if auto-egress is off or the CA can't be prepared — fail safe: the command then
// runs tokenized exactly as before (a 401), never a throw. The CA path is single-quoted
// so a HOME with spaces is safe; values are local paths/ports, never user input.
// Zenux's own loopback services must never be routed back into the proxy, and the CUSTOMER's
// existing exemptions must survive. The prefix is a bare `export`, so writing a fixed value here
// silently discarded whatever NO_PROXY the developer had — a machine with
// NO_PROXY=.internal.example would start sending internal traffic through the MITM proxy the
// moment Zenux routed a command. Merge instead, ours first, de-duplicated, order preserved.
function noProxyValue(): string {
  // ONLY Zenux's own loopback services. 127.0.0.1 is where the proxy (:14322) and the daemon
  // (:14323) listen; ::1 is the same host. Nothing else belongs here — an over-broad default
  // exempts destinations from the boundary, and a sibling loopback address like 127.0.0.2 is a
  // perfectly good exfiltration sink, not a Zenux service.
  const out = ['localhost', '127.0.0.1', '::1']
  const seen = new Set(out)
  for (const key of ['NO_PROXY', 'no_proxy']) {
    for (const raw of (process.env[key] || '').split(',')) {
      const part = raw.trim()
      if (part && !seen.has(part)) { seen.add(part); out.push(part) }
    }
  }
  return out.join(',')
}

function proxyEnvPrefix(): string {
  if (!AUTO_EGRESS) return ''
  let ca: string
  try { ca = caCertPath() } catch { return '' }
  const p = `http://127.0.0.1:${PROXY_PORT}`
  const vars = [
    `${PROXY_MARKER}=1`,
    `HTTP_PROXY=${p}`, `HTTPS_PROXY=${p}`, `http_proxy=${p}`, `https_proxy=${p}`,
    // NODE_USE_ENV_PROXY makes Node's own http/https and native fetch honour the proxy env.
    // Without it node:http ignores HTTP_PROXY entirely — measured: a credential sent with
    // http.request reached the destination (200) with the variables set, and is refused (403)
    // once this is added. Largest single client-class bypass on this platform.
    'NODE_USE_ENV_PROXY=1',
    `ALL_PROXY=${p}`, `all_proxy=${p}`,
    `NO_PROXY=${noProxyValue()}`, `no_proxy=${noProxyValue()}`,
    `NODE_EXTRA_CA_CERTS='${ca}'`, `CURL_CA_BUNDLE='${ca}'`, `REQUESTS_CA_BUNDLE='${ca}'`,
    `GIT_SSL_CAINFO='${ca}'`, `SSL_CERT_FILE='${ca}'`,
    // Node's built-in fetch/undici (what the Anthropic & OpenAI JS SDKs use) does NOT honour
    // HTTP_PROXY on its own, so a tokenized Node-SDK call would go DIRECT to the provider and
    // fail unresolved (#134). NODE_USE_ENV_PROXY=1 makes Node's internal undici route through
    // the proxy env we set above. Additive & version-safe: Node builds that don't support the
    // flag simply ignore it (behaviour = today's known limit). Legacy http/https modules are
    // still not covered — documented residual.
    `NODE_USE_ENV_PROXY=1`,
  ]
  return 'export ' + vars.join(' ') + '; '
}

// Fail-open is the right availability choice, but it must not be fail-SILENT (#109): if the
// hook degrades, secrets flow raw and nothing records that interception stopped. On every
// fail-open path, best-effort append a HOOK_ERROR event so the blind spot is visible in the
// audit/dashboard. Never throws, never blocks, never carries the raw payload (which could
// itself contain a secret) — only a short reason string.
// #266: returns whether the record actually landed. It writes into ~/.zenux, so the one
// condition most likely to force a fail-open — that directory being unwritable — is also the
// condition that silently swallows the record of it. When this returns false the caller must
// say so on stdout instead, which needs no filesystem.
function emitHookError(reason: string): boolean {
  try { append(newEvent({ event: 'HOOK_ERROR', tool: 'hook', surface: 'cli', meta: reason })); return true }
  catch { return false }
}

// The user-facing half of #266. `systemMessage` is rendered by Claude Code itself, so it does
// not depend on the audit log, the dashboard, or the model choosing to pass it on — and a
// degraded gate is precisely the moment none of those can be relied on. Still fails open: the
// call proceeds, the user simply stops being told they are protected when they are not.
function degraded(reason: string): void {
  process.stdout.write(JSON.stringify({
    systemMessage: `Zenux did not scan this tool call — ${reason}`
      + '. The call ran unprotected. Check that ~/.zenux exists and is writable, then run: zenux verify',
  }))
}

// Every fail-open path funnels through here so the two halves cannot drift apart, and so the
// Go twin (hook-go/main.go) has exactly one shape to mirror.
// #205 — see the Go twin in hook-go/main.go for the full reasoning. In short: this used to be
// loud ONLY when the audit write also failed, which put the loudest signal on the rarest case
// and silence on the one an attacker can trigger on demand. Both channels now fire, always —
// the audit row is durable but needs a writable ~/.zenux, `systemMessage` needs no filesystem,
// and neither alone survives every failure this function exists to report.
function failOpen(reason: string): void {
  emitHookError(reason) // durable record, best-effort
  degraded(reason)      // in-session warning, no filesystem required
}

// Fail closed on detection — decided 2026-08-15 (#301, merged #303), and the Go twin lives in
// hook-go/main.go. #122's lesson is why both exist: a fix in one runtime is not a fix in the
// other, and this path is exercised for BOTH by test/degraded-visible.ts.
//
// Scope is narrow on purpose. A call where nothing was detected still fails open, because
// #266's argument holds there: blocking the agent over a Zenux bug is how a gate gets
// uninstalled. Only a call carrying a RECOGNIZED credential the vault could not seal is denied.
function blockKnownSecret(): void {
  const message = 'Zenux blocked this tool call: it recognized a credential but the vault '
    + 'could not store it safely. The raw input was not executed. Check that ~/.zenux is '
    + 'healthy and writable, then run: zenux verify'
  try {
    append(newEvent({ event: 'VAULT_ERROR', tool: 'hook', surface: 'cli',
      meta: 'recognized credential blocked because the vault could not seal it' }))
  } catch { /* the structured deny response is the independent visibility path */ }
  process.stdout.write(JSON.stringify({
    systemMessage: message,
    hookSpecificOutput: {
      hookEventName: 'PreToolUse',
      permissionDecision: 'deny',
      permissionDecisionReason: message,
    },
  }))
}

class VaultSealFailure extends Error {
  constructor() { super('vault could not seal a recognized credential'); this.name = 'VaultSealFailure' }
}

// Context captured from the Claude Code hook payload, attached to each event so
// the audit can show WHERE and in WHICH session a secret was caught.
interface Ctx { session?: string; project?: string; targetPath?: string }

// #96 raised the Go hook's budget from 2s to 8s because 2s tripped on ordinary
// large-but-slow input (a multi-MB write on a loaded machine) — a false fail-open on
// legitimate traffic. The Node path never got that fix and was still at 2s, failing open
// ~4x sooner than the Go path on exactly the input #96 was about. Keep the two in sync.
const STDIN_TIMEOUT_MS = 8000

// Returns (data, timedOut). Two things matter here beyond "read stdin" (#203):
//
// 1. The timer MUST be cleared. It used to be left pending, and since a live timer keeps
//    Node's event loop alive, the process could not exit until it fired — every tool call
//    cost a flat ~2.1s even though the hook finished in ~100ms. Measured 2144ms -> 147ms.
//    unref() would also work; clearTimeout is explicit about the intent.
// 2. A timeout must be DISTINGUISHABLE from a malformed payload. It used to resolve with
//    whatever partial data had arrived, which then failed JSON.parse and was audited as
//    "not valid JSON" — so a slow-stream bypass looked exactly like a client bug. Return
//    the timeout as its own signal and let the caller name it, matching hook-go/main.go.
// #207: must stay identical to hook-go/main.go's maxScanBytes.
const MAX_SCAN_BYTES = 20 << 20 // 20 MB

function readStdin(): Promise<{ data: string; timedOut: boolean }> {
  return new Promise(resolve => {
    let data = ''
    let done = false
    const finish = (timedOut: boolean) => {
      if (done) return
      done = true
      clearTimeout(t)
      resolve({ data, timedOut })
    }
    const t = setTimeout(() => finish(true), STDIN_TIMEOUT_MS)
    process.stdin.setEncoding('utf8')
    process.stdin.on('data', c => (data += c))
    process.stdin.on('end', () => finish(false))
    process.stdin.on('error', () => finish(false))
  })
}

function tokenizeField(text: string, tool: string, field: string, ctx: Ctx): { out: string; events: ReturnType<typeof newEvent>[] } {
  const matches = findSecrets(text)
  if (matches.length === 0) return { out: text, events: [] }
  const events: ReturnType<typeof newEvent>[] = []
  let out = ''
  let cursor = 0
  // Replace from the end keeps indices valid; build left-to-right using sorted matches.
  for (const m of matches) {
    const preview = maskSecret(m.value)
    const secretLength = m.value.length
    // Bind the token to where the secret is actually headed, captured now (#54), so a
    // racing attacker can't win first egress and exfiltrate it. null => proxy TOFU (prior).
    const boundHost = intendedHost(text, m)
    let token: string
    try {
      token = vault.issue(m.value, m.type, boundHost, {
        preview, secretLength, caughtVia: tool, field, project: ctx.project,
      })
    } catch { throw new VaultSealFailure() }
    if (!token) throw new VaultSealFailure()
    out += text.slice(cursor, m.start) + token
    cursor = m.end
    events.push(newEvent({
      event: 'INTERCEPTED', tool, secretType: m.type, token,
      preview, secretLength, field, project: ctx.project,
      targetPath: ctx.targetPath,
      session: ctx.session, surface: 'cli',
    }))
  }
  out += text.slice(cursor)
  return { out, events }
}

// Deny-by-default: recursively walk EVERY string value in the tool input (any
// field, any depth) through tokenizeField, instead of an allowlist of known field
// names. An allowlist misses a secret smuggled in file_path, NotebookEdit.new_source,
// a nested array/object, or any field a future tool adds (#13). Returns a transformed
// copy; pushes events and flips `sink.changed` when anything was tokenized.
interface Sink { changed: boolean; events: ReturnType<typeof newEvent>[] }
function deepTokenize(value: unknown, fieldPath: string, tool: string, ctx: Ctx, sink: Sink): unknown {
  if (typeof value === 'string') {
    if (!value) return value
    const { out, events } = tokenizeField(value, tool, fieldPath || 'input', ctx)
    if (events.length) { sink.changed = true; sink.events.push(...events) }
    return out
  }
  if (Array.isArray(value)) {
    return value.map((v, i) => deepTokenize(v, `${fieldPath}[${i}]`, tool, ctx, sink))
  }
  if (value && typeof value === 'object') {
    const o: Record<string, unknown> = {}
    for (const [k, v] of Object.entries(value)) {
      o[k] = deepTokenize(v, fieldPath ? `${fieldPath}.${k}` : k, tool, ctx, sink)
    }
    return o
  }
  return value
}

async function main() {
  const { data: raw, timedOut } = await readStdin()
  // #96/#109/#203: fail-open on a read past budget is a real bypass — record it under its
  // own reason (matching hook-go/main.go) so it can never be confused with a client sending
  // malformed JSON. Same wording on both implementations keeps audit triage path-agnostic.
  // #205: loud on BOTH channels, and stop — falling through to parse an empty string reported
  // "not valid JSON" for what was actually a read timeout.
  if (timedOut) {
    failOpen(`stdin read timed out (>${STDIN_TIMEOUT_MS / 1000}s) — call allowed unscanned`); return
  }

  // #207: the scan is linear (~0.35 ms/KB measured), so a large enough payload exhausts the
  // host's hook budget and the process is KILLED — no output, no audit row, no warning. That is
  // the worst shape a fail-open can take, because nothing survives to say it happened. Declining
  // above the ceiling converts a silent kill into a loud, recorded refusal. Go twin: maxScanBytes
  // in hook-go/main.go — keep the two numbers identical.
  if (Buffer.byteLength(raw, 'utf8') > MAX_SCAN_BYTES) {
    failOpen(`payload is ${Math.floor(Buffer.byteLength(raw, 'utf8') / (1 << 20))} MB, above the `
      + `${MAX_SCAN_BYTES / (1 << 20)} MB scan budget — call allowed unscanned`)
    return
  }
  // #210: NOT JSON.parse. Parsing turns every number into a double, so a literal a double
  // cannot hold exactly (12345678901234567890, 9007199254740993) comes back changed and the
  // tool then runs with the changed value — silent corruption caused by the security tool,
  // and only on calls where a secret was tokenized. See lib/json-preserve.
  let preserved: ReturnType<typeof parsePreservingNumbers>
  try { preserved = parsePreservingNumbers(raw) } catch { failOpen('stdin payload was not valid JSON — call allowed unchanged'); return }
  const payload: any = preserved.value

  const firstStr = (...v: unknown[]): string | undefined =>
    v.find(x => typeof x === 'string' && x.length > 0) as string | undefined
  const tool: string = payload.tool_name || payload.tool || ''
  const input = payload.tool_input || payload.toolInput || {}
  const cwd: string = payload.cwd || payload.workdir || ''
  const ctx: Ctx = {
    session: payload.session_id || payload.sessionId || undefined,
    project: cwd ? path.basename(cwd) : undefined,
    // #196: capture the path this call was about to write, so the audit can answer
    // "which of my files holds a token now?". Every tool that writes names its target in
    // one of these; a tool with none (Bash, WebFetch, most MCP calls) simply has no path.
    targetPath: firstStr(input.file_path, input.notebook_path, input.path, input.filePath),
  }
  // #94: the matcher is now '*', so this runs for every tool. Pure read/search tools are the
  // one exemption — rewriting a Grep pattern or a Read path breaks the call and protects
  // nothing, since neither writes to disk nor transmits. See lib/hook-matchers.
  if (!shouldScanInput(tool)) { process.stdout.write('{}'); return }

  const sink: Sink = { changed: false, events: [] }
  const updated = deepTokenize(input, '', tool, ctx, sink) as Record<string, unknown>

  for (const e of sink.events) { try { append(e) } catch { /* fail safe */ } }

  // Auto-egress (#45): a tokenized Bash command gets routed through the proxy so its
  // token resolves at the bound host instead of 401-ing. Only when we actually changed
  // the command, only for Bash, and never twice. Any failure here is swallowed — the
  // command still runs tokenized.
  // #380: route when we tokenized something (the original #45 reason — the token must resolve
  // at the bound host) OR when the command is capable of outbound HTTP(S) at all. The second
  // arm is the whole point: a credential produced DURING execution is invisible here, so
  // `sink.changed` is false and the request would never reach the #379 boundary.
  //
  // Routing is NOT a security verdict. It only decides whether the boundary gets to look.
  let didRoute = false
  if (/^bash$/i.test(tool) && typeof updated.command === 'string'
      && !updated.command.includes(PROXY_MARKER)
      // Never prepend to a command that opens with a shell control operator — that would
      // produce `export …; ; cmd` (a syntax error). Such input is already-invalid shell;
      // we leave it tokenized-but-unrouted rather than compound the breakage.
      && !/^\s*([;&|)]|&&|\|\|)/.test(updated.command)
      && (sink.changed || shouldRouteThroughZenux(updated.command).route)) {
    try {
      const prefix = proxyEnvPrefix()
      if (prefix) { updated.command = prefix + updated.command; didRoute = true }
    } catch { /* fail safe: leave the tokenized command as-is */ }
  }

  // Emit the rewrite when we tokenized OR when we only added routing. Before #380 this was
  // `sink.changed` alone, so a routed-but-unmodified command would have had its prefix
  // computed and then thrown away with a `{}`.
  if (sink.changed || didRoute) {
    // restore() puts the exact original characters back where a lossy literal was held aside
    // (#210). On a payload with no such literal it is a no-op and returns the same string.
    process.stdout.write(preserved.restore(JSON.stringify({
      // No permissionDecision: Claude Code evaluates the user's own permission rules against the
      // rewritten input. 'allow' here skipped the user's prompt for every routed command (curl | bash, npx).
      hookSpecificOutput: { hookEventName: 'PreToolUse', updatedInput: updated },
    })))
  } else {
    process.stdout.write('{}')
  }
}

main().catch(err => {
  // A recognized credential that could not be sealed is a DENY, not a fail-open (#301/#303).
  // Everything else keeps the old behaviour deliberately.
  if (err instanceof VaultSealFailure) { blockKnownSecret(); return }
  failOpen(`hook threw: ${(err as Error)?.name || 'error'} — call allowed unchanged`)
})
