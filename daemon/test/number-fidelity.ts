// #210: tokenizing a secret must not change any OTHER value in the tool input.
//
// The hook parses tool_input, walks it, and re-serializes. Both runtimes decoded numbers into
// doubles, so a literal a double cannot hold exactly came back changed and Claude Code ran the
// tool with the changed value:
//
//   12345678901234567890  ->  12345678901234567000
//   9007199254740993      ->  9007199254740992
//
// No error, no audit row, a wrong result — and only on calls where a secret happened to be
// tokenized, which makes it look unrelated to Zenux. Snowflake IDs, database bigints, amounts
// in minor units and nanosecond timestamps are all in this range and all common in MCP calls.
//
// Runs against every shipped PreToolUse implementation: the Go binary (what the CLI install
// actually wires), the TS source, and the vendored plugin bundle.
import { spawnSync, execFileSync } from 'child_process'
import * as crypto from 'crypto'
import * as fs from 'fs'
import * as os from 'os'
import * as path from 'path'

let pass = 0, fail = 0
const check = (cond: boolean, msg: string) => {
  console.log(`${cond ? 'PASS' : 'FAIL'}  ${msg}`)
  cond ? pass++ : fail++
}

const DAEMON = path.resolve(__dirname, '..')
const REPO = path.resolve(DAEMON, '..')
const TSNODE = path.join(DAEMON, 'node_modules', '.bin', 'ts-node')
const BUNDLE = path.join(REPO, 'hooks', 'bin', 'znxr-hook.js')

// Build the Go hook into a temp path rather than trusting whatever binary is installed —
// this test has to fail on a source regression, not on a stale ~/.zenux/bin (#204's lesson).
function buildGo(): string | null {
  const outBin = path.join(fs.mkdtempSync(path.join(os.tmpdir(), 'znxr-go-')), 'hook')
  try {
    execFileSync('go', ['build', '-o', outBin, '.'], { cwd: path.join(DAEMON, 'hook-go'), stdio: 'pipe' })
    return outBin
  } catch { return null }
}

const goBin = buildGo()
const impls: { name: string; cmd: string; args: string[] }[] = [
  { name: 'ts   ', cmd: TSNODE, args: ['--transpile-only', path.join(DAEMON, 'znxr-hook.ts')] },
  { name: 'plugin', cmd: process.execPath, args: [BUNDLE] },
]
if (goBin) impls.unshift({ name: 'go   ', cmd: goBin, args: [] })
else console.log('NOTE  go toolchain not available — Go hook not exercised here')

function runHook(impl: { cmd: string; args: string[] }, payloadText: string): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'znxr-num-'))
  const r = spawnSync(impl.cmd, impl.args, {
    input: payloadText, encoding: 'utf8',
    env: { ...process.env, ZENUX_DIR: dir, ZNXR_AUTO_EGRESS: '0' },
  })
  return r.stdout || ''
}

const canary = () => 'sk-ant-api03-' + crypto.randomBytes(24).toString('hex')

// Literals a double cannot hold, plus spellings a round-trip would rewrite. A tool that
// string-matches its own input is entitled to get back what it sent, so `1.0` and `1E5` are
// held to the same standard as the ones that lose value.
const LITERALS: [string, string][] = [
  ['snowflake id', '12345678901234567890'],
  ['2^53+1', '9007199254740993'],
  ['negative bigint', '-98765432109876543210'],
  ['nanosecond timestamp', '1699999999123456789'],
  ['high-precision decimal', '3.141592653589793238462643383279'],
  ['trailing-zero spelling', '1.0'],
  ['uppercase exponent', '1E5'],
  ['explicit plus exponent', '2.5e+10'],
  ['money in minor units', '900719925474099.31'],
]

for (const impl of impls) {
  console.log(`\n--- ${impl.name.trim()} ---`)

  // ── the defect ─────────────────────────────────────────────────────────────
  for (const [label, lit] of LITERALS) {
    const secret = canary()
    const payload = `{"tool_name":"mcp__db__query","session_id":"n210","tool_input":{"n":${lit},"key":"${secret}"}}`
    const out = runHook(impl, payload)
    const tokenized = /ZNXR_[0-9a-f]{24}/.test(out)
    check(tokenized && out.includes(`"n":${lit}`),
      `${impl.name} ${label} (${lit}) survives the tokenizing round-trip exactly`)
  }

  // ── the same literals nested, since the walk is recursive ──────────────────
  {
    const secret = canary()
    const payload = `{"tool_name":"mcp__x__y","session_id":"n210","tool_input":{"rows":[{"id":12345678901234567890},{"id":9007199254740993}],"deep":{"a":{"b":[-98765432109876543210]}},"key":"${secret}"}}`
    const out = runHook(impl, payload)
    check(out.includes('12345678901234567890') && out.includes('9007199254740993') && out.includes('-98765432109876543210'),
      `${impl.name} literals nested in arrays and objects survive too`)
  }

  // ── a number-shaped run INSIDE a string must not be rewritten as a number ──
  {
    const secret = canary()
    const payload = `{"tool_name":"Write","session_id":"n210","tool_input":{"content":"version 9007199254740993 and id 12345678901234567890","key":"${secret}"}}`
    const out = runHook(impl, payload)
    check(out.includes('"version 9007199254740993 and id 12345678901234567890"'),
      `${impl.name} digits inside a string stay inside that string`)
  }

  // ── escapes must not desynchronize the string scanner ─────────────────────
  //    A value ending in an escaped backslash is the case that would break a naive
  //    scanner: mistake the closing quote for an escaped one and everything after it is
  //    read as if it were outside a string, so the next literal gets substituted in the
  //    wrong context. A Windows path is the realistic way this arrives.
  {
    const secret = canary()
    const payload = `{"tool_name":"Write","session_id":"n210","tool_input":{"content":"path is C:\\\\","n":12345678901234567890,"quote":"he said \\"9007199254740993\\"","key":"${secret}"}}`
    const out = runHook(impl, payload)
    check(out.includes('"n":12345678901234567890') && /ZNXR_[0-9a-f]{24}/.test(out),
      `${impl.name} a string ending in an escaped backslash does not desynchronize the scan`)
    check(out.includes('9007199254740993') && !out.includes('"n2"'),
      `${impl.name} an escaped quote inside a string keeps its digits inside that string`)
  }

  // A fail-open is `{}` or a systemMessage-only response (#205) — never a deny, never a rewrite.
function failsOpenQuietly(out: string): boolean {
  const t = out.trim()
  if (t === '{}') return true
  try {
    const j = JSON.parse(t)
    return j?.hookSpecificOutput === undefined && typeof j?.systemMessage === 'string'
  } catch { return false }
}

// ── truncated input must fail open, not throw or hang ─────────────────────
  {
    // #205: a fail-open now carries a systemMessage instead of a bare `{}`. What matters here
    // is unchanged and still asserted — it fails OPEN (no deny, no crash, no hang) and proposes
    // no rewrite of the user's input.
    check(failsOpenQuietly(runHook(impl, '{"tool_name":"Write","tool_input":{"a":"unterminated\\')),
      `${impl.name} input ending mid-escape fails open`)
  }

  // ── ordinary values are untouched, so the fix cannot regress the common case ─
  {
    const secret = canary()
    const payload = `{"tool_name":"Bash","session_id":"n210","tool_input":{"timeout":120000,"ratio":0.5,"neg":-1,"zero":0,"exp":1e-7,"yes":true,"nul":null,"command":"echo ${secret}"}}`
    const out = runHook(impl, payload)
    const ok = ['"timeout":120000', '"ratio":0.5', '"neg":-1', '"zero":0', '"exp":1e-7', '"yes":true', '"nul":null']
      .every(frag => out.includes(frag))
    check(ok, `${impl.name} ordinary numbers, booleans and null are unchanged`)
  }

  // ── no secret means no rewrite at all: the hook must stay out of the way ────
  {
    const payload = `{"tool_name":"mcp__db__query","session_id":"n210","tool_input":{"id":12345678901234567890}}`
    const out = runHook(impl, payload).trim()
    check(out === '{}', `${impl.name} a payload with no secret is passed through untouched`)
  }

  // ── the sentinel machinery must never leak into output ─────────────────────
  {
    const secret = canary()
    const payload = `{"tool_name":"Write","session_id":"n210","tool_input":{"n":12345678901234567890,"content":"k=${secret}"}}`
    const out = runHook(impl, payload)
    check(!/ZNXRNUM/.test(out), `${impl.name} no placeholder survives into the emitted input`)
  }

  // ── invalid JSON still fails open the same way ─────────────────────────────
  {
    check(failsOpenQuietly(runHook(impl, '{not json')), `${impl.name} malformed JSON still fails open`)
  }
}

console.log(`\n${pass}/${pass + fail} passed`)
process.exit(fail === 0 ? 0 : 1)
