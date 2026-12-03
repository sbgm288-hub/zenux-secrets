// #266: when the gate stops working, it has to say so.
//
// #109 established that fail-open must not be fail-silent and implemented it as a HOOK_ERROR
// row in the audit. That row is written into ~/.zenux — so the single condition most likely to
// force a fail-open, that directory being unwritable, is also the condition that swallows the
// record of it. Measured against the shipped binary before this fix: a payload carrying a real
// credential came back `{}` / exit 0, byte-identical to "I scanned this and found nothing",
// and nothing was written anywhere.
//
// A security control that stops working and looks exactly like it is working is worse than no
// control, because the user acts on a guarantee they no longer have. The fix keeps failing
// OPEN — blocking the agent over a Zenux bug is how a gate gets uninstalled — and adds
// `systemMessage`, which Claude Code renders itself and which needs no filesystem.
//
// Both runtimes are driven as real processes, because the CLI path runs the Go binary and the
// plugin path runs the Node bundle; a fix in one is not a fix in the other (#122).
import { spawnSync } from 'child_process'
import * as fs from 'fs'
import * as os from 'os'
import * as path from 'path'

let pass = 0, fail = 0
const check = (cond: boolean, msg: string) => {
  console.log(`${cond ? 'PASS' : 'FAIL'}  ${msg}`)
  cond ? pass++ : fail++
}

const DAEMON = path.resolve(__dirname, '..')
const GO_SRC = path.join(DAEMON, 'hook-go')
const TS_SRC = path.join(DAEMON, 'znxr-hook.ts')
const TSNODE = path.join(DAEMON, 'node_modules', '.bin', 'ts-node')

// A credential shape the detector definitely knows, minted per run so no earlier run's vault
// state can explain a pass.
const CANARY = 'sk-ant-api03-' + Array.from({ length: 48 },
  () => 'abcdefghijklmnopqrstuvwxyz0123456789'[Math.floor(Math.random() * 36)]).join('')
const PAYLOAD = JSON.stringify({ tool_name: 'Write', tool_input: { file_path: '/tmp/x.env', content: `K=${CANARY}` } })

// Build the Go hook from source so the test measures this tree, not whatever binary happens to
// be installed. If the toolchain is missing, say so rather than quietly testing one runtime.
let goBin: string | null = path.join(GO_SRC, 'znxr-hook-test')
{
  const b = spawnSync('go', ['build', '-o', goBin, '.'], { cwd: GO_SRC, encoding: 'utf8' })
  if (b.status !== 0) { console.log('INFO  go build unavailable — Go runtime not checked'); goBin = null }
}

type Impl = { name: string; run: (payload: string, dir: string) => { stdout: string; status: number | null } }

const impls: Impl[] = []
if (goBin) impls.push({
  name: 'go',
  run: (payload, dir) => {
    const r = spawnSync(goBin!, [], { input: payload, encoding: 'utf8', env: { ...process.env, ZENUX_DIR: dir } })
    return { stdout: r.stdout || '', status: r.status }
  },
})
impls.push({
  name: 'ts',
  run: (payload, dir) => {
    const r = spawnSync(TSNODE, ['--transpile-only', TS_SRC], {
      input: payload, encoding: 'utf8', env: { ...process.env, ZENUX_DIR: dir },
    })
    return { stdout: r.stdout || '', status: r.status }
  },
})

// A ZENUX_DIR that cannot be created, for any uid.
//
// The obvious version — chmod 0500 on the parent — is a no-op under root, and CI containers
// routinely run as root. It cost a real diagnosis: the shipped binary "failed" this check in a
// node:20 container while passing identically on a normal user account, because root simply
// ignored the mode and the vault write succeeded. The test could not create the condition it
// was testing, and looked exactly like a shipped regression.
//
// A regular FILE as the parent is refused by the kernel for everyone: mkdir under it is
// ENOTDIR regardless of privilege.
function unwritableDir(): string {
  const blocker = path.join(fs.mkdtempSync(path.join(os.tmpdir(), 'znxr-ro-')), 'not-a-dir')
  fs.writeFileSync(blocker, '')
  return path.join(blocker, 'zenux')
}
const writableDir = () => fs.mkdtempSync(path.join(os.tmpdir(), 'znxr-rw-'))

for (const impl of impls) {
  // 1. The failure this issue is about.
  {
    const dir = unwritableDir()
    const { stdout, status } = impl.run(PAYLOAD, dir)
    let json: any = null
    try { json = JSON.parse(stdout) } catch { /* asserted below */ }

    check(json !== null, `${impl.name}: still emits parseable JSON when the vault dir is unwritable`)
    check(status === 0, `${impl.name}: still exits 0 — the user's tool call is not blocked`)
    check(typeof json?.systemMessage === 'string' && json.systemMessage.length > 0,
      `${impl.name}: says the call was not scanned, on a channel that needs no filesystem`)
    check(!stdout.includes(CANARY), `${impl.name}: the warning never carries the secret it failed to protect`)
    check(/zenux verify/.test(json?.systemMessage || ''),
      `${impl.name}: tells the user how to check whether they are protected`)

    // The severe half, and the reason this is not merely a visibility issue. When the vault
    // cannot store the plaintext, handing back a token splices a ZNXR_ string into the user's
    // file that resolves to nothing — their credential destroyed by the tool that exists to
    // protect it. issueLocked's own #209 comment says exactly that must never happen, and it
    // happened anyway, on two separate paths: a failed saveDB, and a failed encryptSecret
    // when the vault key itself could not be created. Unprotected is recoverable; destroyed
    // is not, so the hook must leave the secret alone rather than tokenize into a void.
    check(!/ZNXR_[0-9a-f]{24}/.test(stdout),
      `${impl.name}: does NOT hand back a token it could not store — the credential is left intact`)
    // POSTURE CHANGE, decided 2026-08-15 (#301, merged #303): a call carrying a RECOGNIZED
    // credential that could not be sealed is now DENIED rather than allowed through with a
    // warning. #266's argument — blocking over a Zenux bug is how a gate gets uninstalled —
    // still governs every call where nothing was detected; those are untouched and still
    // fail open. The assertion below therefore keeps its original intent (never splice a
    // token, never propose a rewrite of the user's input) and adds the new decision.
    check(json?.hookSpecificOutput?.updatedInput === undefined,
      `${impl.name}: proposes no rewrite of the user's input when the vault is unavailable`)
    check(json?.hookSpecificOutput?.permissionDecision === 'deny',
      `${impl.name}: denies the call rather than letting a recognized credential through unsealed`)
  }

  // 2. The normal path must stay silent, or the warning becomes noise and gets ignored —
  //    which would reproduce the original bug by a different route.
  {
    const dir = writableDir()
    const { stdout } = impl.run(PAYLOAD, dir)
    let json: any = null
    try { json = JSON.parse(stdout) } catch { /* asserted below */ }
    check(json?.systemMessage === undefined, `${impl.name}: no warning on a healthy run`)
    check(JSON.stringify(json).includes('ZNXR_'), `${impl.name}: healthy run still tokenizes`)
    check(!stdout.includes(CANARY), `${impl.name}: healthy run does not echo the secret`)

    const audit = path.join(dir, 'audit.jsonl')
    check(fs.existsSync(audit) && fs.readFileSync(audit, 'utf8').includes('"INTERCEPTED"'),
      `${impl.name}: healthy run records the interception`)
  }

  // 3. REVERSED 2026-08-17 (#205). This previously asserted that a degradation with a WRITABLE
  //    audit stays silent in-session — "does not warn twice". That reasoning assumed the audit
  //    row is a warning the user sees. It is not: it is a line in a JSONL file, surfaced later
  //    in a dashboard, and #212 lets the same adversary who caused the failure delete it. So
  //    there was no "twice" — there was once, later, and never, in-session.
  //
  //    The practical consequence was that the loudest signal fired on the RAREST case (nothing
  //    can be recorded) while the case an attacker triggers on demand — a payload nested past
  //    Go's JSON limit, so the credential proceeds unscanned — was silent and byte-identical to
  //    a clean scan. Both channels now fire, always: durable-but-needs-a-filesystem, and
  //    in-session-but-ephemeral. Neither alone survives every failure this reports.
  {
    const dir = writableDir()
    const { stdout } = impl.run('not valid json at all', dir)
    let json: any = null
    try { json = JSON.parse(stdout) } catch { /* asserted below */ }
    check(typeof json?.systemMessage === 'string' && json.systemMessage.length > 0,
      `${impl.name}: a degradation warns the user in-session even when the audit is writable`)
    check(fs.existsSync(path.join(dir, 'audit.jsonl')),
      `${impl.name}: and still records it durably in the audit`)
    const audit = path.join(dir, 'audit.jsonl')
    check(fs.existsSync(audit) && fs.readFileSync(audit, 'utf8').includes('HOOK_ERROR'),
      `${impl.name}: the recorded degradation is a HOOK_ERROR row (#109 unchanged)`)
  }
}

// Both runtimes must reach the same decision, or the CLI and plugin paths have different
// safety properties and the guarantee is only as good as which one you installed.
if (impls.length === 2) {
  const dir1 = unwritableDir(), dir2 = unwritableDir()
  const a = JSON.parse(impls[0].run(PAYLOAD, dir1).stdout || '{}')
  const b = JSON.parse(impls[1].run(PAYLOAD, dir2).stdout || '{}')
  check(!!a.systemMessage === !!b.systemMessage, 'Go and TS agree on whether to warn')
}

if (goBin) { try { fs.unlinkSync(goBin) } catch { /* best effort */ } }

console.log(`\n${pass}/${pass + fail} passed`)
process.exit(fail === 0 ? 0 : 1)
