// Proves Zenux's native Codex integration without touching the operator's real ~/.codex.
// A child process gets a throwaway HOME because znxr-connect resolves its client paths at
// module load time. Importing the connector is safe: main() is guarded by require.main.

import * as fs from 'fs'
import * as os from 'os'
import * as path from 'path'
import { spawnSync } from 'child_process'
import { spawnTs } from './_tsnode'

if (process.env.ZNXR_CODEX_WIRING_PROBE === '1') {
  // eslint-disable-next-line @typescript-eslint/no-var-requires
  const { wireCodexHooks } = require('../znxr-connect')
  wireCodexHooks()
  wireCodexHooks() // idempotency is part of the contract
  process.exit(0)
}

const home = fs.mkdtempSync(path.join(os.tmpdir(), 'znxr-codex-home-'))
const codex = path.join(home, '.codex')
const file = path.join(codex, 'hooks.json')
fs.mkdirSync(codex, { recursive: true })
const foreign = { matcher: '^Bash$', hooks: [{ type: 'command', command: '/opt/acme/check' }] }
fs.writeFileSync(file, JSON.stringify({ description: 'keep', hooks: { PreToolUse: [foreign] } }))

const env = {
  ...process.env,
  HOME: home,
  USERPROFILE: home,
  HOMEDRIVE: path.parse(home).root.replace(/\\$/, ''),
  HOMEPATH: home.slice(path.parse(home).root.length - 1),
  ZENUX_DIR: path.join(home, '.zenux'),
  ZNXR_CODEX_WIRING_PROBE: '1',
}
const probe = spawnTs(__filename, { encoding: 'utf8', env })

let config: any = {}
try { config = JSON.parse(fs.readFileSync(file, 'utf8')) } catch { /* checks fail below */ }
const hooks = config.hooks || {}
const ours = (event: string) => (hooks[event] || []).filter((e: any) =>
  JSON.stringify(e).includes('znxr-'))
const mode = fs.statSync(file).mode & 0o777

const checks: [string, boolean][] = [
  ['wiring child exited 0', probe.status === 0],
  ['foreign PreToolUse hook preserved', (hooks.PreToolUse || []).some((e: any) => JSON.stringify(e).includes('/opt/acme/check'))],
  ['unrelated top-level metadata preserved', config.description === 'keep'],
  ['exactly one Zenux PreToolUse entry after two runs', ours('PreToolUse').length === 1],
  ['exactly one Zenux PostToolUse entry after two runs', ours('PostToolUse').length === 1],
  ['exactly one Zenux UserPromptSubmit entry after two runs', ours('UserPromptSubmit').length === 1],
  ['Codex PostToolUse command selects Codex output contract', JSON.stringify(ours('PostToolUse')).includes('ZNXR_HOOK_CLIENT=codex')],
  ['all Zenux command hooks have a bounded timeout', ['PreToolUse', 'PostToolUse', 'UserPromptSubmit'].every(k => ours(k)[0]?.hooks?.[0]?.timeout === 10)],
  ['hooks.json is owner-only', mode === 0o600],
]

// Invalid JSON must never be silently replaced with a fresh Zenux-only config.
const invalid = '{ this is the user config, but malformed }\n'
fs.writeFileSync(file, invalid)
const refused = spawnTs(__filename, { encoding: 'utf8', env })
checks.push(
  ['invalid existing Codex config is refused', refused.status !== 0],
  ['invalid existing Codex config bytes are preserved', fs.readFileSync(file, 'utf8') === invalid],
)

let pass = 0
for (const [label, ok] of checks) { console.log(`${ok ? 'PASS' : 'FAIL'}  ${label}`); if (ok) pass++ }
console.log(`\n${pass}/${checks.length} passed`)
if (pass !== checks.length) console.log(`--- probe stderr ---\n${probe.stderr}\n--- refusal stderr ---\n${refused.stderr}`)
fs.rmSync(home, { recursive: true, force: true })
process.exit(pass === checks.length ? 0 : 1)
