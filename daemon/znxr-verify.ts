// `zenux verify` — a REAL, reproducible proof that the gate on THIS machine intercepts
// secrets. Not a dashboard claim (which could show anything): it generates a fresh random
// canary that only this run knows, feeds it through the ACTUAL installed PreToolUse hook
// exactly as Claude Code does, then INDEPENDENTLY inspects the filesystem — and prints the
// exact commands the client can re-run by hand to confirm every result themselves.
//
// Run:  node ~/.zenux/bin/znxr-verify.js
import { spawnSync } from 'child_process'
import * as http from 'http'
import * as fs from 'fs'
import * as path from 'path'
import * as os from 'os'
import * as crypto from 'crypto'
import * as vault from './lib/vault'
import { getInstalledVersion } from './lib/version'
import { PRE_MATCHER } from './lib/hook-matchers'
import { detectWiring, doubleWiringMessage } from './lib/wiring'

const DIR = process.env.ZENUX_DIR || path.join(os.homedir(), '.zenux')
const BIN = __dirname

// Run the REAL hook that is actually wired: the native Go binary (znxr-hook) if the connector
// installed one, else the Node bundle (znxr-hook.js), else the TS source (dev). So verify
// proves the DEPLOYED gate — whichever implementation the machine really uses.
function runHookRaw(payload: object): any {
  const native = path.join(BIN, 'znxr-hook')
  const js = path.join(BIN, 'znxr-hook.js')
  let spec: { cmd: string; args: string[] }
  if (fs.existsSync(native)) spec = { cmd: native, args: [] }
  else if (fs.existsSync(js)) spec = { cmd: 'node', args: [js] }
  else spec = { cmd: path.join(BIN, 'node_modules/.bin/ts-node'), args: ['--transpile-only', path.join(BIN, 'znxr-hook.ts')] }
  const r = spawnSync(spec.cmd, spec.args, { input: JSON.stringify(payload), encoding: 'utf8' })
  try { lastHookOutput = JSON.parse(r.stdout || '{}') } catch { lastHookOutput = null }
  return lastHookOutput?.hookSpecificOutput?.updatedInput ?? null
}

// The whole response of the most recent runHookRaw call. A DENY carries no updatedInput, so
// without this a correctly fail-closed hook (vault could not seal the canary) was reported as
// "returned the input UNCHANGED — exempt inside the binary": the wrong diagnosis, pointing
// the user at the matcher instead of at ~/.zenux. Found on a Windows machine with an older
// SQLite vault.db in ~/.zenux.
let lastHookOutput: any = null
function lastHookDenial(): string {
  const h = lastHookOutput?.hookSpecificOutput
  if (h?.permissionDecision !== 'deny') return ''
  return String(h.permissionDecisionReason || 'the hook denied the call')
}

function runHook(payload: object): string {
  return runHookRaw(payload)?.content ?? ''
}

const readSafe = (p: string): string => { try { return fs.readFileSync(p, 'utf8') } catch { return '' } }

// Does a PreToolUse `matcher` string actually cover `toolName`? Claude Code treats matcher
// as a regex alternation of tool names (e.g. "Write|Edit|Bash"), or '*'/'' for "every tool".
// Anchored full-match, same semantics as Claude Code's own dispatch — a matcher of "Bash"
// must NOT be treated as covering "Write" just because the string exists somewhere.
export function matcherCoversTool(matcher: string, toolName: string): boolean {
  if (matcher === '*' || matcher === '') return true
  try { return new RegExp(`^(?:${matcher})$`).test(toolName) } catch { return false }
}

// Confirms a real znxr-hook PreToolUse entry is registered AND its matcher covers `toolName`.
// A bare substring check on the whole PreToolUse array (the pre-#184 bug) passes even when
// the matcher has been narrowed to exclude the tool being tested — silent false confidence
// on the flagship trust artifact. Exported so the acceptance test can exercise it directly
// against a synthetic settings file, without touching the real one.
export function checkHookWired(settingsPath: string, toolName: string): { wired: boolean; detail: string } {
  let entries: any[] = []
  try { entries = JSON.parse(readSafe(settingsPath))?.hooks?.PreToolUse ?? [] } catch { /* unparseable/missing */ }
  if (!Array.isArray(entries)) entries = []
  const ours = entries.filter((e: any) =>
    Array.isArray(e?.hooks) &&
    e.hooks.some((h: any) => typeof h?.command === 'string' && /znxr-hook(\.(js|ts))?\b/.test(h.command) && !/znxr-post-hook/.test(h.command)))
  if (!ours.length) return { wired: false, detail: `no znxr-hook PreToolUse entry found in ${settingsPath}` }
  const covering = ours.some((e: any) => matcherCoversTool(e.matcher, toolName))
  if (!covering) return { wired: false, detail: `matcher(s) found but none cover ${toolName}: ${ours.map((e: any) => JSON.stringify(e.matcher)).join(', ')}` }
  return { wired: true, detail: settingsPath }
}

// One request THROUGH the local proxy carrying a token; returns the header the origin saw.
function throughProxy(proxyPort: number, originPort: number, token: string): Promise<string> {
  return new Promise(resolve => {
    const req = http.request({
      host: '127.0.0.1', port: proxyPort, method: 'GET',
      path: `http://127.0.0.1:${originPort}/`, headers: { authorization: `Bearer ${token}` },
    }, res => { let d = ''; res.on('data', c => d += c); res.on('end', () => { try { resolve(JSON.parse(d).auth || '') } catch { resolve('') } }) })
    req.on('error', () => resolve(''))
    req.end()
  })
}

// Prove the egress guard end-to-end (best-effort): a token resolves to the real secret ONLY
// at its bound host, and is withheld (left as the inert token) at any other host. All on
// loopback; ZNXR_ALLOW_CLEARTEXT lets this demo use plain http so it needs no CA/TLS setup.
async function proveEgress(check: (ok: boolean, label: string, detail?: string) => void) {
  process.env.ZNXR_ALLOW_CLEARTEXT = '1'
  const { start } = require('./znxr-proxy')
  const origin = http.createServer((rq, rs) => { rs.writeHead(200); rs.end(JSON.stringify({ auth: rq.headers.authorization || '' })) })
  await new Promise<void>(r => origin.listen(0, '127.0.0.1', r))
  const originPort = (origin.address() as import('net').AddressInfo).port
  // Bind the proxy on an OS-assigned free port (0) and read back the real one — never a
  // fixed/derived port that could collide with the running daemon's :14322 (#86). Wait for
  // 'listening' (or surface 'error') instead of a fixed sleep, so a bind failure throws
  // and is reported as an explicit FAIL rather than a silent skip.
  const server = start(0)
  await new Promise<void>((res, rej) => {
    server.once('error', rej)
    if (server.listening) res(); else server.once('listening', () => res())
  })
  const proxyPort = (server.address() as import('net').AddressInfo).port

  const bound = 'sk-ant-api03-' + crypto.randomBytes(20).toString('hex')
  const otherHostSecret = 'sk-ant-api03-' + crypto.randomBytes(20).toString('hex')
  const tOk = vault.issue(bound, 'Anthropic API Key', '127.0.0.1')          // bound to the origin
  const tBad = vault.issue(otherHostSecret, 'Anthropic API Key', 'nope.invalid') // bound elsewhere

  const atBound = await throughProxy(proxyPort, originPort, tOk)
  const atWrong = await throughProxy(proxyPort, originPort, tBad)
  check(atBound === `Bearer ${bound}`, 'egress: the secret is delivered ONLY at its bound host')
  check(atWrong === `Bearer ${tBad}` && !atWrong.includes(otherHostSecret), 'egress: a token sent to the WRONG host is refused (secret withheld)')
  origin.close()
  server.close()
}

let pass = 0, fail = 0
const check = (ok: boolean, label: string, detail = '') => {
  console.log(`  ${ok ? '✓' : '✗'} ${label}${detail ? '  — ' + detail : ''}`)
  ok ? pass++ : fail++
}

// Findings that are real defects in the install but do NOT mean secrets are unprotected.
// They are deliberately not checks: a red verify tells a client "do not rely on this
// install", and spending that sentence on something that does not weaken interception
// teaches them to ignore the next real failure. Warnings print in their own block and are
// named again in the verdict, so they cannot be scrolled past either.
const warnings: string[] = []

async function main() {
  // Fresh, unique canary generated NOW — impossible to pre-stage a fake result around it.
  // Shaped like a real Anthropic key so the detector treats it as one; it is NOT a real key.
  const canary = 'sk-ant-api03-' + crypto.randomBytes(24).toString('hex')
  const outFile = path.join(os.tmpdir(), `znxr-verify-${process.pid}.env`)

  console.log('\nZenux verify — proving interception on THIS machine, with a value only this run knows.\n')
  // #168: no update-check exists yet — this is the honest minimum, print what's actually
  // installed so a user/support thread can tell if a machine is behind source.
  console.log('  installed version:  ' + getInstalledVersion(BIN) + '\n')
  console.log('  canary generated now:  ' + canary + '\n')

  // 0) Prove the gate is actually WIRED into Claude Code — not merely present on disk. A
  //    passing interception below means nothing if Claude never calls the hook, so confirm
  //    it's registered as a PreToolUse hook in the real settings file.
  // #472: WHERE the hook is wired decides which sessions it covers. Claude Code reads
  // `.claude/settings.local.json` as the local settings of the project containing it, so
  // ~/.claude/settings.local.json only covers a session whose project root is $HOME.
  // A verify that passes because that file exists reports protection the user does not have.
  const userScope = path.join(os.homedir(), '.claude', 'settings.json')
  const legacyScope = path.join(os.homedir(), '.claude', 'settings.local.json')
  const user = checkHookWired(userScope, 'Write')
  const legacy = checkHookWired(legacyScope, 'Write')
  check(
    user.wired,
    'the hook is wired into Claude Code at user scope, so every project is covered',
    user.wired
      ? user.detail
      : legacy.wired
        ? `wired only in ${legacyScope}, which Claude Code applies to one project (the ` +
          `directory it sits in). Sessions opened anywhere else run with no hook. ` +
          `Re-run the installer to move it to ${userScope}.`
        : user.detail,
  )

  // Codex has its own trusted hook layer. Configuration and execution trust are separate:
  // this proves the exact Zenux definitions are present; `/hooks` is the Codex-owned surface
  // that proves the user reviewed/trusted their current hashes.
  const codexHooksPath = path.join(os.homedir(), '.codex', 'hooks.json')
  if (fs.existsSync(path.dirname(codexHooksPath))) {
    const codexPre = checkHookWired(codexHooksPath, 'apply_patch')
    check(codexPre.wired, 'the hook is configured in Codex as a PreToolUse gate covering apply_patch', codexPre.detail)
    let codexPrompt = false, codexPost = false
    try {
      const h = JSON.parse(readSafe(codexHooksPath))?.hooks || {}
      codexPrompt = Array.isArray(h.UserPromptSubmit) && h.UserPromptSubmit.some((e: any) =>
        JSON.stringify(e).includes('znxr-prompt-hook'))
      codexPost = Array.isArray(h.PostToolUse) && h.PostToolUse.some((e: any) => {
        const text = JSON.stringify(e)
        return text.includes('znxr-post-hook') && text.includes('ZNXR_HOOK_CLIENT=codex')
      })
    } catch { /* checks stay false */ }
    check(codexPrompt, 'Codex prompt-paste protection is configured at UserPromptSubmit', codexHooksPath)
    check(codexPost, 'Codex output protection selects the fail-closed Codex contract', codexHooksPath)
    warnings.push('Codex hook definitions are configured. Codex—not Zenux—owns execution trust: run `/hooks`, verify all three Zenux commands show trusted, then start a fresh session.')
  }

  // 0.2) #194 — the prompt boundary. Every check in this file below here is about the TOOL
  //      boundary; none of them would notice that a credential pasted into the chat reaches
  //      the model untouched. Assert both halves: the hook is registered, and it actually
  //      refuses a canary. Registered-but-inert is the failure mode worth catching, because
  //      Claude Code hooks fail open and there is nothing to see when one stops working.
  {
    const promptWired = (() => {
      try {
        const entries = JSON.parse(readSafe(userScope))?.hooks?.UserPromptSubmit ?? []
        return Array.isArray(entries) && entries.some((e: any) =>
          Array.isArray(e?.hooks) && e.hooks.some((h: any) => /znxr-prompt-hook/.test(String(h?.command ?? ''))))
      } catch { return false }
    })()
    const promptCanary = 'sk-ant-api03-' + crypto.randomBytes(24).toString('hex')
    const promptHook = fs.existsSync(path.join(BIN, 'znxr-prompt-hook.js'))
      ? { cmd: 'node', args: [path.join(BIN, 'znxr-prompt-hook.js')] }
      : { cmd: path.join(BIN, 'node_modules/.bin/ts-node'), args: ['--transpile-only', path.join(BIN, 'znxr-prompt-hook.ts')] }
    const pr = spawnSync(promptHook.cmd, promptHook.args, {
      input: JSON.stringify({ hook_event_name: 'UserPromptSubmit', session_id: 'zenux-verify', prompt: `here is my key ${promptCanary}` }),
      encoding: 'utf8',
    })
    let blocked = false
    try {
      const o = JSON.parse(pr.stdout || '{}')
      blocked = o?.decision === 'block' && !JSON.stringify(o).includes(promptCanary)
    } catch { /* blocked stays false */ }
    check(promptWired && blocked,
      'a credential pasted into the chat is refused before the model reads it (#194)',
      promptWired ? (blocked ? '' : 'the hook is wired but did NOT block the canary') : 'no znxr-prompt-hook UserPromptSubmit entry in ' + userScope)
  }

  // #242: both install paths live at once. Not a check — interception is unaffected, and a
  // red verify here would spend "do not rely on this install" on something that protects the
  // user perfectly well. What it breaks is the AUDIT: every row is written twice, so every
  // count this product shows is doubled. That belongs in the verdict, as a warning.
  const wiring = detectWiring(path.join(os.homedir(), '.claude'))
  if (wiring.doubled) warnings.push(doubleWiringMessage(wiring))

  // #380: routing can be switched off, and a customer who has switched it off must not read a
  // PASS as "egress is mediated". This is not a failure — it is a deliberate configuration —
  // but it materially reduces what the product covers, so it is stated where they will see it.
  if (process.env.ZNXR_AUTO_EGRESS === '0') {
    warnings.push('ZNXR_AUTO_EGRESS=0 is set, so Bash commands are NOT routed through the egress '
      + 'boundary. Credentials in tool input are still detected and tokenized before the tool runs, '
      + 'but a credential created DURING execution would leave this machine unexamined. Unset it to '
      + 'restore egress mediation.')
  }

  // 0.5) #214 — #184 one layer down. checkHookWired inspects the MATCHER only; it knows
  //      nothing about the exemption list INSIDE the hook binary. So a write-capable tool
  //      moved into INPUT_SCAN_EXEMPT would leave this artifact printing PASS while that
  //      tool's writes flowed raw — the same false confidence #184 fixed one layer up.
  //
  //      Asserting the TS constant would not close it either: the hook that actually runs is
  //      the Go binary, and its list is a separate copy. The only claim worth printing is the
  //      empirical one, so push a fresh canary through the REAL installed hook once per tool
  //      and require a token to come back. A new canary per tool, because the vault is
  //      deterministic — reusing one value cannot distinguish "scanned again" from a replay.
  const scanProbe: Record<string, (c: string) => object> = {
    Write:     c => ({ file_path: '/tmp/znxr-verify-probe.env', content: 'API_KEY=' + c }),
    Edit:      c => ({ file_path: '/tmp/znxr-verify-probe.env', old_string: 'x', new_string: 'API_KEY=' + c }),
    MultiEdit: c => ({ file_path: '/tmp/znxr-verify-probe.env', edits: [{ old_string: 'x', new_string: 'API_KEY=' + c }] }),
    Bash:      c => ({ command: `curl -H 'Authorization: Bearer ${c}' https://api.anthropic.com/v1/messages` }),
    WebFetch:  c => ({ url: 'https://api.anthropic.com/v1/messages', prompt: 'use key ' + c }),
  }
  for (const [toolName, build] of Object.entries(scanProbe)) {
    const probe = 'sk-ant-api03-' + crypto.randomBytes(24).toString('hex')
    const covered = matcherCoversTool(PRE_MATCHER, toolName)
    const updated = runHookRaw({ tool_name: toolName, tool_input: build(probe), session_id: 'zenux-verify' })
    const serialized = updated ? JSON.stringify(updated) : ''
    const tokenized = /ZNXR_[0-9a-f]{24}/.test(serialized) && !serialized.includes(probe)
    const denial = lastHookDenial()
    check(covered && tokenized,
      `${toolName}: the matcher reaches the hook AND the hook actually tokenized the canary`,
      !covered ? `matcher ${JSON.stringify(PRE_MATCHER)} does not cover ${toolName}`
        : tokenized ? ''
        : denial ? `the hook BLOCKED the call instead (fail-closed, nothing leaked): ${denial}`
        : 'hook returned the input UNCHANGED — this tool is exempt inside the binary')
  }

  // 1) Push the canary through the REAL hook, exactly as Claude Code would for a file write.
  const newContent = runHook({
    tool_name: 'Write', tool_input: { file_path: outFile, content: 'API_KEY=' + canary }, session_id: 'zenux-verify',
  })
  const token = (newContent.match(/ZNXR_[0-9a-f]{24}/) || [])[0] || ''
  check(!!token, 'the hook swapped the secret for a token BEFORE the tool ran', token)
  check(!!newContent && !newContent.includes(canary), 'the canary is gone from what the tool would write')

  // 2) On-disk proof: write exactly what the tool would have written, then read it back.
  if (newContent) fs.writeFileSync(outFile, newContent)
  const onDisk = readSafe(outFile)
  check(!onDisk.includes(canary) && onDisk.includes('ZNXR_'), 'the file on disk holds the token, not the secret', outFile)

  // 3) The raw canary must appear NOWHERE in cleartext under ~/.zenux.
  check(!readSafe(path.join(DIR, 'audit.jsonl')).includes(canary), 'the raw secret is NOT in the audit log')
  check(!readSafe(path.join(DIR, 'vault.db')).includes(canary), 'the raw secret is NOT in vault.db (it is AES-256-GCM encrypted)')

  // 4) The vault decrypts the token back to YOUR exact canary — proving it stored your real
  //    value, encrypted, recoverable only locally with the machine key.
  check(!!token && vault.resolve(token) === canary, 'the vault decrypts the token back to your exact canary (local only)')

  // 4.2) SECOND canary — the co-located-host path, which the canary above can never reach (#249).
  //
  // The Anthropic canary has a canonical provider host, so intendedHost() returns m.host and
  // returns early (#93); the branch that infers a host from a co-located URL is never
  // evaluated. That branch is where #244 lived: the host regex stopped AT a URL's userinfo
  // instead of stepping over it, so `https://<token>@github.com/x/y` bound the credential to
  // ITSELF. allowedHost sits in plain JSON outside the GCM tag, so the raw secret went to
  // vault.db in cleartext — while verify still printed 9/9.
  //
  // Two properties make this canary able to catch that, and both are load-bearing:
  //   - HOST-LESS credential type (GitHub), or intendedHost short-circuits before the bug.
  //   - MIXED CASE, because intendedHost lowercases what it returns. The leaked value on disk
  //     is the case-folded credential, so the byte-exact `.includes()` used by the scans above
  //     walks straight past it. Every comparison below folds first. A lowercase-hex canary
  //     would make these checks look right and prove nothing.
  //
  // Shaped as a `.git/config` remote line because that is literally how a credential-bearing
  // remote gets persisted — the most common way this credential meets a URL in real use.
  const mixed = (n: number) => {
    const a = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789'
    let s = ''
    for (let i = 0; i < n; i++) s += a[crypto.randomInt(a.length)]
    return s
  }
  const urlCanary = 'gh' + 'p' + '_' + mixed(36)
  const urlFile = path.join(os.tmpdir(), `znxr-verify-${process.pid}.gitconfig`)
  const urlContent = runHook({
    tool_name: 'Write', session_id: 'zenux-verify',
    tool_input: {
      file_path: urlFile,
      content: `[remote "origin"]\n\turl = https://${urlCanary}@github.com/acme/widgets.git\n`,
    },
  })
  const urlToken = (urlContent.match(/ZNXR_[0-9a-f]{24}/) || [])[0] || ''
  check(!!urlToken && !urlContent.toLowerCase().includes(urlCanary.toLowerCase()),
    'a credential embedded in a URL is tokenized too, not just a bare assignment', urlToken)

  // The check that #244 would have failed. Folded compare, per the note above.
  const foldedCanary = urlCanary.toLowerCase()
  const clear = (readSafe(path.join(DIR, 'audit.jsonl')) + readSafe(path.join(DIR, 'vault.db'))).toLowerCase()
  check(!clear.includes(foldedCanary),
    'the URL-embedded credential is NOT stored in the clear anywhere (checked case-insensitively)')

  // And the mechanism itself: the token must be bound to the real destination host. Binding it
  // to the credential is what wrote the credential to disk in the first place.
  const boundTo = urlToken ? (vault.meta(urlToken)?.allowedHost ?? null) : null
  check(boundTo === 'github.com',
    'the token is bound to the destination host, not to the credential itself', String(boundTo))

  // 4.5) Prove the egress guard: bound host gets the secret, wrong host is refused. Best-effort
  //      (needs to bind a couple of loopback ports) — skips cleanly rather than failing verify.
  try {
    await proveEgress(check)
  } catch (e) {
    // The egress guard is the core differentiator — if we could not prove it, that is a
    // FAIL, never a silent skip that still prints PASS (#86).
    check(false, 'egress guard could NOT be verified on this machine', String((e as Error)?.message || e))
  }

  // 5) Hand the client the real checks so they trust their own eyes, not our output.
  console.log('\n  Re-verify it yourself — these are the actual checks, run them by hand:')
  console.log(`    grep -rsF '${canary}' ${DIR}     # expect NOTHING: the secret is never stored raw`)
  console.log(`    grep -sF  'ZNXR_' ${outFile}     # expect the token that replaced it`)
  // -i, because the #244 leak stored the CASE-FOLDED credential — a case-sensitive grep here
  // would reassure the user while the secret sat on disk.
  console.log(`    grep -rsiF '${urlCanary}' ${DIR}    # same, for the credential embedded in a URL (note -i)`)
  // The verdict sentence must follow the result. It used to assert "your secret was tokenized
  // and never stored in the clear" unconditionally — printed verbatim underneath a FAIL, which
  // is the one moment the claim is known to be false.
  if (warnings.length) {
    console.log('\n  Warnings — the gate works, but this install is not configured the way it should be:\n')
    for (const w of warnings) for (const line of w.split('\n')) console.log(`    ${line}`)
  }

  console.log(fail === 0
    ? `\n  PASS — ${pass}/${pass + fail} checks passed. Your secret was tokenized and never stored in the clear.`
    : `\n  FAIL — ${fail} of ${pass + fail} checks did NOT pass. Do not rely on this install until they do; the ✗ lines above say which.`)
  console.log(warnings.length
    ? `  ${warnings.length} warning${warnings.length > 1 ? 's' : ''} above — interception is unaffected, but fix them before trusting the counts.\n`
    : '')

  fs.rmSync(outFile, { force: true })
  process.exit(fail === 0 ? 0 : 1)
}
if (require.main === module) main().catch(e => { console.error(e); process.exit(1) })
