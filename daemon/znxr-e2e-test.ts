// End-to-end self-test: issue -> tokenize (via the real PreToolUse hook) -> vault
// roundtrip. Egress resolution (token -> real value at the network boundary) is
// the proxy's job and is exercised only when znxr-proxy.ts is present; this test
// covers everything up to egress so it runs without the TLS proxy / CA.
//
// Run under the launcher per the contract:
//   npx ts-node znxr-launch.ts -- npx ts-node znxr-e2e-test.ts
// Use an isolated dir to avoid touching a real vault:
//   ZENUX_DIR=/tmp/znxr-e2e npx ts-node --transpile-only znxr-e2e-test.ts

import { spawnSync } from 'child_process'
import * as path from 'path'
import { readAll } from './lib/audit'
import * as vault from './lib/vault'

const j = (...p: string[]) => p.join('')
const secret = j('s', 'k', '-', 'ant', '-', 'api03-', 'E2Edeadbeef0123456789ABCDEFghij')

const payload = JSON.stringify({
  tool_name: 'Bash',
  tool_input: { command: `curl -H "Authorization: Bearer ${secret}" https://api.anthropic.com/v1/messages` },
})

const hook = path.resolve(__dirname, 'znxr-hook.ts')
const tsnode = path.resolve(__dirname, 'node_modules/.bin/ts-node')
const r = spawnSync(tsnode, ['--transpile-only', hook], { input: payload, encoding: 'utf8' })

let fail = 0
const check = (c: boolean, m: string) => { if (!c) fail++; console.log(`${c ? 'ok  ' : 'FAIL'} ${m}`) }

const out = JSON.parse(r.stdout || '{}')
const cmd: string = out?.hookSpecificOutput?.updatedInput?.command ?? ''
const token = (cmd.match(/ZNXR_[0-9a-f]+/) || [])[0] || ''

check(cmd.includes('ZNXR_'), 'tool input tokenized')
check(!cmd.includes(secret), 'real secret removed from tool input')
check(readAll().some(e => e.event === 'INTERCEPTED' && e.token === token), 'interception event recorded')
check(vault.resolve(token) === secret, 'vault resolves the token back to the real secret (proxy uses this at egress)')

console.log(fail ? `\nE2E FAILED (${fail})` : '\nE2E PASSED')
process.exit(fail ? 1 : 0)
