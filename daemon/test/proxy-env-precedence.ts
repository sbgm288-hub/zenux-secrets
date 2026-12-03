// What Zenux does to the developer's existing proxy configuration (#380).
//
// The routing prefix is a bare `export`, so every variable it names REPLACES whatever the
// developer had for the duration of that command. That is fine for HTTP_PROXY — routing is the
// point — and was quietly wrong for NO_PROXY: a machine with `NO_PROXY=.internal.example` had
// its internal traffic pulled into the MITM proxy the moment Zenux routed a command.
//
// It also pins the trap this file was almost written INTO: the loopback exemption must cover
// Zenux's own services and nothing else. `127.0.0.2` is a sibling loopback address and a
// perfectly good exfiltration sink; exempting it would make every routing test in this repo
// vacuous while looking tidy.
import { spawnSync } from 'child_process'
import * as fs from 'fs'
import * as os from 'os'
import * as path from 'path'

const ROOT = path.resolve(__dirname, '..')
const GO_HOOK = path.join(ROOT, 'hook-go', 'hook')
const TS_HOOK = path.join(ROOT, 'znxr-hook.ts')
const TS_NODE = path.join(ROOT, 'node_modules', '.bin', 'ts-node')

let pass = 0, fail = 0
const ok = (c: boolean, m: string) => { c ? pass++ : fail++; console.log(`${c ? 'PASS' : 'FAIL'}  ${m}`) }

const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'znxr-precedence-'))
fs.mkdirSync(path.join(dir, 'ca'), { recursive: true })
fs.writeFileSync(path.join(dir, 'ca', 'ca.crt'), 'x')

function hookEnvFor(cmd: string, extra: Record<string, string>, runtime: 'go' | 'ts'): string {
  const payload = JSON.stringify({ tool_name: 'Bash', tool_input: { command: cmd } })
  const env = { ...process.env, ZENUX_DIR: dir, ...extra }
  const r = runtime === 'go'
    ? spawnSync(GO_HOOK, [], { input: payload, encoding: 'utf8', env, timeout: 20000 })
    : spawnSync(TS_NODE, ['--transpile-only', TS_HOOK], { input: payload, encoding: 'utf8', env, cwd: ROOT, timeout: 60000 })
  return r.stdout || ''
}
const grab = (out: string, name: string) => (out.match(new RegExp(`${name}=([^ "']+)`)) || [])[1] || ''

const CMD = 'curl https://api.example.com/v1/x'

// The Go binary is built by `go build -C hook-go -o hook .`, which the suite's own
// documentation tells you to run first — but the release gate runs the suite BEFORE building
// anything, so it is legitimately absent there. Say so loudly rather than failing: a missing
// build artifact is not a product defect, and silently passing would be worse than either.
const goBuilt = fs.existsSync(GO_HOOK)
if (!goBuilt) {
  console.log('NOTE  the Go hook binary is not built — the Go half is NOT VERIFIED in this run')
  console.log('      (build it with: go build -C hook-go -o hook .)')
}

for (const runtime of (goBuilt ? ['go', 'ts'] : ['ts']) as Array<'go' | 'ts'>) {
  console.log(`\n=== ${runtime} hook ===`)

  const plain = hookEnvFor(CMD, {}, runtime)
  ok(/ZNXR_EGRESS_ON=1/.test(plain), `${runtime}: a network command is routed`)

  const np = grab(plain, 'NO_PROXY')
  ok(np.split(',').includes('127.0.0.1') && np.split(',').includes('localhost'),
    `${runtime}: Zenux's own loopback services are exempt (${np})`)
  ok(!np.split(',').includes('127.0.0.2'),
    `${runtime}: a sibling loopback address is NOT exempt — an attacker sink on 127.0.0.2 still reaches the boundary`)

  // The customer's exemptions must survive.
  const merged = grab(hookEnvFor(CMD, { NO_PROXY: '.internal.example,10.0.0.0/8' }, runtime), 'NO_PROXY')
  const parts = merged.split(',')
  ok(parts.includes('.internal.example') && parts.includes('10.0.0.0/8'),
    `${runtime}: the developer's NO_PROXY entries are preserved, not discarded (${merged})`)
  ok(parts.includes('127.0.0.1'), `${runtime}: and Zenux's own exemptions are still there`)
  ok(new Set(parts).size === parts.length, `${runtime}: the merged list has no duplicates`)

  // Documented, deliberate: HTTP_PROXY is REPLACED. Zenux cannot chain to an upstream proxy, so
  // this is an unsupported configuration rather than a silent partial one — asserted here so the
  // behaviour cannot drift away from what KNOWN_LIMITATIONS says.
  const withUpstream = hookEnvFor(CMD, { HTTP_PROXY: 'http://corp.example:3128', HTTPS_PROXY: 'http://corp.example:3128' }, runtime)
  ok(grab(withUpstream, 'HTTPS_PROXY').includes('127.0.0.1'),
    `${runtime}: an existing upstream proxy is REPLACED by Zenux's (documented limitation, not chaining)`)

  ok(/ALL_PROXY=/.test(plain), `${runtime}: ALL_PROXY is set too, for clients that honour only that`)
  ok(/NODE_USE_ENV_PROXY=1/.test(plain), `${runtime}: NODE_USE_ENV_PROXY is set — node:http ignores the proxy without it`)
}

console.log(`\n${pass}/${pass + fail} passed${goBuilt ? '' : ' (Go half NOT VERIFIED — binary absent)'}`)
process.exit(fail ? 1 : 0)
