// Isolated correctness test for the safe core (patterns + vault).
// Run with an isolated dir:  ZENUX_DIR=/tmp/znxr-test npx ts-node --transpile-only test-core.ts
// Fake secrets are assembled at runtime so this file holds no credential shape.

import { findSecrets } from './lib/patterns'
import * as vault from './lib/vault'
import * as fs from 'fs'
import * as os from 'os'
import * as path from 'path'

const j = (...p: string[]) => p.join('')

// Clearly-fake, well-formed sample secrets (assembled, never a literal here).
const samples: Array<{ type: string; value: string }> = [
  { type: 'Anthropic API Key', value: j('s', 'k', '-', 'ant', '-', 'api03-', 'FAKEdeadbeef0123456789ABCDEFghij') },
  { type: 'Stripe Secret Key', value: j('s', 'k', '_', 'live_', 'FAKE0123456789abcdefXYZ') },
  { type: 'AWS Access Key',    value: j('A', 'K', 'IA', 'FAKE0123456789AB') },
  { type: 'Slack Token',       value: j('xox', 'b', '-', 'FAKE-0123456789-abcdef') },
  { type: 'GitHub Token',      value: j('gh', 'p', '_', 'FAKE0123456789abcdefABCDEFghijklmnopqr') },
]

let pass = 0, fail = 0
const ok = (cond: boolean, msg: string) => { cond ? pass++ : fail++; console.log(`${cond ? 'PASS' : 'FAIL'}  ${msg}`) }

console.log('--- detection ---')
for (const s of samples) {
  const hits = findSecrets(s.value)
  ok(hits.length === 1 && hits[0].value === s.value, `detect ${s.type}`)
}

// Detection inside a realistic command, mixed with safe text.
const cmd = `curl -H "Authorization: Bearer ${samples[0].value}" https://api.anthropic.com/v1/x`
ok(findSecrets(cmd).some(h => h.value === samples[0].value), 'detect secret embedded in a command')
ok(findSecrets('just a normal sentence with no secrets').length === 0, 'no false positive on plain text')

console.log('--- vault crypto ---')
for (const s of samples) {
  const t1 = vault.issue(s.value, s.type)
  const t2 = vault.issue(s.value, s.type)
  ok(t1.startsWith('ZNXR_'), `token format ${s.type}`)
  ok(t1 === t2, `deterministic token ${s.type}`)
  ok(vault.resolve(t1) === s.value, `resolve roundtrip ${s.type}`)
}

console.log('--- no plaintext leak in public view ---')
const pub = JSON.stringify(vault.list())
ok(samples.every(s => !pub.includes(s.value)), 'vault.list() never exposes a plaintext secret')
ok(vault.size() === samples.length, `vault holds ${samples.length} distinct tokens`)

console.log('--- crypto integrity + key perms ---')
const DIR = process.env.ZENUX_DIR || path.join(os.homedir(), '.zenux')
// AES-256-GCM integrity: flip a stored ciphertext byte -> resolve must WITHHOLD the secret.
//
// The signal here changed with #115. resolve() used to let the auth-tag failure throw; it now
// catches it and returns null, because the only caller is the egress proxy and it calls
// resolve() inside a String.replace callback mid-request — a throw there surfaces as a 502
// with no explanation, while null leaves the inert token on the wire, which is the same
// fail-safe path as a host mismatch. The property under test is unchanged (a tampered entry
// must never yield a secret); only how the refusal is signalled.
const tok = vault.issue(samples[0].value, samples[0].type)
const dbFile = path.join(DIR, 'vault.db')
const db = JSON.parse(fs.readFileSync(dbFile, 'utf8'))
const enc: string = db[tok].enc
db[tok].enc = enc.slice(0, -1) + (enc.slice(-1) === '0' ? '1' : '0')
fs.writeFileSync(dbFile, JSON.stringify(db))
ok(vault.resolve(tok) === null, 'GCM integrity: tampered ciphertext yields no secret (auth tag)')
db[tok].enc = enc; fs.writeFileSync(dbFile, JSON.stringify(db)) // restore
ok(vault.resolve(tok) === samples[0].value, 'and the restored entry resolves again')
// vault.key must be owner-only.
const keyMode = fs.statSync(path.join(DIR, 'vault.key')).mode & 0o777
ok(keyMode === 0o600, `vault.key perms are 0600 (got ${keyMode.toString(8)})`)

console.log(`\n${pass} passed, ${fail} failed`)
process.exit(fail ? 1 : 0)
