// #194: the prompt boundary. A credential pasted into the chat used to reach the model
// untouched — no PreToolUse hook sees it, because no tool has run yet.
//
// Runs the hook as a real process over stdin/stdout, exactly as Claude Code invokes it, and
// runs the SAME cases against the vendored plugin bundle. The bundle is a copy of the daemon
// and copies rot (#151/#204), so a source-only test would let the plugin ship a prompt hook
// that behaves differently from the one this repo tests.
//
// Every case uses a fresh random canary and its own ZENUX_DIR: the vault is deterministic, so
// a reused value cannot distinguish "sealed again" from "already sealed", and a shared dir
// would let one case's rows explain another's pass.
import { spawn, spawnSync } from 'child_process'
import * as crypto from 'crypto'
import * as fs from 'fs'
import * as os from 'os'
import * as path from 'path'

let pass = 0, fail = 0
const check = (cond: boolean, msg: string) => {
  console.log(`${cond ? 'PASS' : 'FAIL'}  ${msg}`)
  cond ? pass++ : fail++
}

const SRC = path.resolve(__dirname, '..', 'znxr-prompt-hook.ts')
const BUNDLE = path.resolve(__dirname, '..', '..', 'hooks', 'bin', 'znxr-prompt-hook.js')
const TSNODE = path.resolve(__dirname, '..', 'node_modules', '.bin', 'ts-node')

interface Run { out: any; dir: string; raw: string }

function runHook(impl: 'src' | 'bundle', payload: unknown, env: Record<string, string> = {}, dirOverride?: string): Run {
  const dir = dirOverride || fs.mkdtempSync(path.join(os.tmpdir(), 'znxr-prompt-'))
  const spec = impl === 'bundle'
    ? { cmd: process.execPath, args: [BUNDLE] }
    : { cmd: TSNODE, args: ['--transpile-only', SRC] }
  const r = spawnSync(spec.cmd, spec.args, {
    input: typeof payload === 'string' ? payload : JSON.stringify(payload),
    encoding: 'utf8',
    env: { ...process.env, ZENUX_DIR: dir, ZNXR_PROMPT_MODE: '', ...env },
  })
  const raw = r.stdout || ''
  let out: any = null
  try { out = JSON.parse(raw) } catch { /* the caller asserts on raw */ }
  return { out, dir, raw }
}

// A ZENUX_DIR that cannot be created, for any uid — same technique as
// test/degraded-visible.ts's unwritableDir(). A regular FILE as the parent is refused by the
// kernel for everyone (mkdir under it is ENOTDIR regardless of privilege), unlike chmod 0500,
// which root ignores.
function unwritableDir(): string {
  const blocker = path.join(fs.mkdtempSync(path.join(os.tmpdir(), 'znxr-prompt-ro-')), 'not-a-dir')
  fs.writeFileSync(blocker, '')
  return path.join(blocker, 'zenux')
}

const auditOf = (dir: string): any[] => {
  try {
    return fs.readFileSync(path.join(dir, 'audit.jsonl'), 'utf8')
      .split('\n').filter(Boolean).map(l => JSON.parse(l))
  } catch { return [] }
}

const savedFiles = (dir: string): string[] => {
  const d = path.join(dir, 'blocked-prompts')
  try { return fs.readdirSync(d).map(f => path.join(d, f)) } catch { return [] }
}

const anthropicCanary = () => 'sk-ant-api03-' + crypto.randomBytes(24).toString('hex')

for (const impl of ['src', 'bundle'] as const) {
  console.log(`\n--- ${impl} ---`)

  // ── the defect: a pasted credential must not reach the model ────────────────
  {
    const secret = anthropicCanary()
    const prompt = `deploy this for me. the key is ${secret} and the endpoint is api.anthropic.com`
    const { out, dir } = runHook(impl, { hook_event_name: 'UserPromptSubmit', session_id: 's1', cwd: '/tmp/proj', prompt })

    check(out?.decision === 'block', `${impl}: a prompt carrying a credential is BLOCKED`)
    const token = (JSON.stringify(out).match(/ZNXR_[0-9a-f]{24}/) || [])[0] || ''
    check(!!token, `${impl}: the refusal names the token the user should paste instead`)
    check(!JSON.stringify(out).includes(secret), `${impl}: the refusal itself does not echo the raw credential`)

    // The whole point. Blocking erases what the user typed, so the tokenized copy is the
    // difference between "protected" and "lost my message".
    const files = savedFiles(dir)
    check(files.length === 1, `${impl}: the message is saved once, tokenized`)
    const saved = files.length ? fs.readFileSync(files[0], 'utf8') : ''
    check(saved.includes(token) && !saved.includes(secret),
      `${impl}: the saved copy holds the TOKEN and not the credential`)
    check(saved.includes('deploy this for me'), `${impl}: the rest of the user's message survives verbatim`)
    check(out?.reason?.includes(files[0] || 'NO-FILE'), `${impl}: the refusal points at that exact file`)
    if (files.length) {
      check((fs.statSync(files[0]).mode & 0o777) === 0o600, `${impl}: the saved copy is 0600`)
      check((fs.statSync(path.dirname(files[0])).mode & 0o777) === 0o700, `${impl}: blocked-prompts/ is 0700`)
    }

    const rows = auditOf(dir).filter(e => e.event === 'PROMPT_INTERCEPTED')
    check(rows.length === 1, `${impl}: exactly one PROMPT_INTERCEPTED row`)
    check(rows[0]?.token === token && rows[0]?.field === 'prompt' && rows[0]?.session === 's1',
      `${impl}: the row carries the token, the prompt field, and the session`)
    check(rows[0]?.project === 'proj', `${impl}: the row records which project the paste happened in`)

    const clear = JSON.stringify(auditOf(dir)) + (fs.existsSync(path.join(dir, 'vault.db')) ? fs.readFileSync(path.join(dir, 'vault.db'), 'utf8') : '')
    check(!clear.includes(secret), `${impl}: the credential is nowhere in the clear under ZENUX_DIR`)
  }

  // ── a prompt with no credential must be completely inert ───────────────────
  {
    const { raw, dir } = runHook(impl, { hook_event_name: 'UserPromptSubmit', session_id: 's2', cwd: '/tmp', prompt: 'what is the capital of France?' })
    check(raw.trim() === '{}', `${impl}: an ordinary prompt is allowed through untouched`)
    check(auditOf(dir).length === 0, `${impl}: an ordinary prompt writes no audit row`)
    check(savedFiles(dir).length === 0, `${impl}: an ordinary prompt saves no file`)
  }

  // ── warn mode: recorded, explicitly NOT protected ──────────────────────────
  {
    const secret = anthropicCanary()
    const { out, dir } = runHook(impl, { hook_event_name: 'UserPromptSubmit', session_id: 's3', cwd: '/tmp', prompt: `key ${secret}` }, { ZNXR_PROMPT_MODE: 'warn' })
    check(out?.decision !== 'block', `${impl}: warn mode does not block`)
    check(/ZNXR_[0-9a-f]{24}/.test(out?.hookSpecificOutput?.additionalContext || ''),
      `${impl}: warn mode tells the model which token replaced what it just read`)
    check((out?.systemMessage || '').includes('did NOT block'),
      `${impl}: warn mode says out loud that this is not protection`)
    check(auditOf(dir).filter(e => e.event === 'PROMPT_INTERCEPTED').length === 1,
      `${impl}: warn mode still records the interception`)
    check(!JSON.stringify(out).includes(secret), `${impl}: warn mode does not echo the raw credential either`)
  }

  // ── multiple credentials in one paste ──────────────────────────────────────
  {
    const a = anthropicCanary()
    const b = 'ghp_' + crypto.randomBytes(18).toString('hex')
    const { out, dir } = runHook(impl, { hook_event_name: 'UserPromptSubmit', session_id: 's4', cwd: '/tmp', prompt: `anthropic=${a}\ngithub=${b}\n` })
    const tokens = [...new Set((JSON.stringify(out).match(/ZNXR_[0-9a-f]{24}/g) || []))]
    check(out?.decision === 'block' && tokens.length === 2, `${impl}: two credentials in one paste produce two tokens`)
    check(auditOf(dir).filter(e => e.event === 'PROMPT_INTERCEPTED').length === 2, `${impl}: one audit row each`)
    const saved = fs.readFileSync(savedFiles(dir)[0], 'utf8')
    check(!saved.includes(a) && !saved.includes(b), `${impl}: neither credential survives in the saved copy`)
  }

  // ── fail-safe: never wedge the user out of their own agent ─────────────────
  {
    const bad = runHook(impl, 'not json at all')
    check(bad.out?.decision === undefined, `${impl}: malformed stdin allows the prompt (fail-open)`)
    check(typeof bad.out?.systemMessage === 'string' && bad.out.systemMessage.length > 0,
      `${impl}: malformed stdin still warns in-session (#459) even though the audit is writable here`)
    check(auditOf(bad.dir).some(e => e.event === 'HOOK_ERROR'),
      `${impl}: fail-open is not fail-SILENT — a HOOK_ERROR is recorded (#109)`)

    const noPrompt = runHook(impl, { hook_event_name: 'UserPromptSubmit', session_id: 's5' })
    check(noPrompt.raw.trim() === '{}', `${impl}: a payload with no prompt field is allowed, does not throw`)

    const empty = runHook(impl, { hook_event_name: 'UserPromptSubmit', prompt: '' })
    check(empty.raw.trim() === '{}', `${impl}: an empty prompt is allowed`)
  }

  // ── #459: fails open silently AND unrecorded under a vault fault ───────────
  // The durable HOOK_ERROR row lives in ~/.zenux — the same directory being unwritable is
  // what forces the vault-seal failure in the first place, so relying on that row alone
  // means the exact fault this exists to report is the one fault it cannot report. Measured
  // against the pre-fix hook: this came back byte-identical to '{}', the same output as a
  // clean scan that found nothing, with nothing written anywhere.
  {
    const secret = anthropicCanary()
    const dir = unwritableDir()
    const { out, raw } = runHook(impl, { hook_event_name: 'UserPromptSubmit', session_id: 's6', cwd: '/tmp', prompt: `key ${secret}` }, {}, dir)

    check(out !== null, `${impl}: still emits parseable JSON when ~/.zenux is unwritable`)
    check(out?.decision === 'block', `${impl}: a credential the vault cannot seal is BLOCKED, not sent to the model (#301)`)
    check(/zenux verify/.test(out?.reason || ''),
      `${impl}: tells the user how to check whether they are protected`)
    check(!raw.includes(secret), `${impl}: the refusal never carries the secret it failed to protect`)
  }

  // Same rule for a vault that EXISTS but cannot be read — the field case: an older SQLite
  // vault.db left by a pre-release build. Before the fix this path threw inside vault.issue,
  // landed in main().catch, and failed open: the key went to the model.
  {
    const secret = anthropicCanary()
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'znxr-prompt-sqlite-'))
    fs.writeFileSync(path.join(dir, 'vault.db'), Buffer.concat([Buffer.from('SQLite format 3\0'), crypto.randomBytes(64)]))
    const { out, raw } = runHook(impl, { hook_event_name: 'UserPromptSubmit', session_id: 's7', cwd: '/tmp', prompt: `key ${secret}` }, {}, dir)
    check(out?.decision === 'block', `${impl}: unreadable (SQLite) vault: the prompt is blocked, not sent`)
    check(!raw.includes(secret), `${impl}: unreadable vault: the refusal never carries the secret`)
    const saved = path.join(dir, 'blocked-prompts')
    const leaked = fs.existsSync(saved) && fs.readdirSync(saved).some(f => fs.readFileSync(path.join(saved, f), 'utf8').includes(secret))
    check(!leaked, `${impl}: unreadable vault: the raw credential is not written to blocked-prompts/`)
    const warn = runHook(impl, { hook_event_name: 'UserPromptSubmit', session_id: 's8', cwd: '/tmp', prompt: `key ${secret}` }, { ZNXR_PROMPT_MODE: 'warn' }, dir)
    check(warn.out?.decision !== 'block', `${impl}: ZNXR_PROMPT_MODE=warn keeps its let-it-through contract`)
  }
}

// ── stdin-timeout follow-up: writing the right JSON is not enough if the process then
// hangs. Codex's own wiring gives this hook a 10s hard external timeout
// (znxr-connect.ts's UserPromptSubmit entry) against an 8s internal STDIN_TIMEOUT_MS — 2s
// of margin. Stdin is deliberately never written to or ended here, reproducing the exact
// condition that trips the internal timeout: a producer still holding the pipe open. Before
// readStdin() detached its listeners and paused the stream on every resolution (not just the
// happy one), the process stayed alive past that margin, Codex killed it, and the
// already-written systemMessage from #459's fix was discarded rather than delivered
// (chatgpt-codex-connector's review on PR #471).
function stdinTimeoutExitsPromptly(impl: 'src' | 'bundle'): Promise<void> {
  return new Promise(resolve => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'znxr-prompt-hang-'))
    const spec = impl === 'bundle'
      ? { cmd: process.execPath, args: [BUNDLE] }
      : { cmd: TSNODE, args: ['--transpile-only', SRC] }
    const start = Date.now()
    const p = spawn(spec.cmd, spec.args, {
      cwd: dir, env: { ...process.env, ZENUX_DIR: dir, ZNXR_PROMPT_MODE: '' }, stdio: ['pipe', 'pipe', 'ignore'],
    })
    let out = ''
    p.stdout.on('data', d => { out += d })
    let settled = false
    const hardTimeout = setTimeout(() => {
      if (settled) return
      settled = true
      check(false, `${impl}: exits before Codex's external 10s hook timeout (stdin held open) — still running at 9.5s`)
      try { p.kill('SIGKILL') } catch { /* gone */ }
      resolve()
    }, 9500)
    p.on('exit', () => {
      if (settled) return
      settled = true
      clearTimeout(hardTimeout)
      const elapsed = Date.now() - start
      check(elapsed < 9500, `${impl}: exits before Codex's external 10s hook timeout (stdin held open) — took ${elapsed}ms`)
      check(/systemMessage/.test(out), `${impl}: still delivers the systemMessage before exiting`)
      resolve()
    })
    // Deliberately never write to or end p.stdin.
  })
}

async function main() {
  for (const impl of ['src', 'bundle'] as const) {
    await stdinTimeoutExitsPromptly(impl)
  }
  console.log(`\n${pass}/${pass + fail} passed`)
  process.exit(fail === 0 ? 0 : 1)
}

main()
