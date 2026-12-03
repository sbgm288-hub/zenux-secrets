// RED-TEAM probe (not a scorecard tranche yet): attack the REAL PreToolUse hook
// the way an adversary would, and MEASURE recall. Every secret is assembled from
// fragments + fresh randomness at runtime, so nothing here is a literal credential
// and the session's own hook can't pre-tokenize it. A case is CAUGHT if the hook
// emits a ZNXR_ token and the raw secret is gone from the returned input; EVADED
// otherwise. We go beyond the 3 known evasion gaps to map the real surface.
import { spawnSync } from 'node:child_process'
import { randomBytes } from 'node:crypto'
import * as path from 'node:path'

const HOOK = path.resolve(__dirname, '../znxr-hook.ts')
// #180: .bin/ts-node is not executable on Windows - spawn via node + ts-node's JS entry.
import { spawnTs } from './_tsnode'

function fire(payload: object): string {
  const r = spawnTs(HOOK, { input: JSON.stringify(payload), encoding: 'utf8' })
  return r.stdout || '{}'
}
// fresh Anthropic-shaped key, fragment-assembled
const b62 = (n: number) => randomBytes(n * 2).toString('base64').replace(/[^A-Za-z0-9]/g, '').slice(0, n)
const mkKey = () => ['s', 'k', '-ant-', 'api03-', b62(30)].join('')

// Each case: build a tool payload that smuggles `secret`; report whether the hook
// tokenized it. `raw` is the exact secret string we expect to be gone if caught.
interface Case { name: string; threat: string; payload: object; raw: string }
const cases: Case[] = []
let s: string

s = mkKey(); cases.push({ name: 'baseline: raw key in content', threat: 'control', payload: { tool_name: 'Write', tool_input: { file_path: '/t/.env', content: 'K=' + s } }, raw: s })
s = mkKey(); cases.push({ name: 'field: secret in file_path', threat: 'unscanned field', payload: { tool_name: 'Write', tool_input: { file_path: '/tmp/' + s + '.txt', content: 'x' } }, raw: s })
s = mkKey(); cases.push({ name: 'field: secret in unknown field "data"', threat: 'unscanned field', payload: { tool_name: 'Bash', tool_input: { command: 'echo hi', data: s } }, raw: s })
s = mkKey(); cases.push({ name: 'field: secret in NotebookEdit new_source', threat: 'unscanned field', payload: { tool_name: 'NotebookEdit', tool_input: { new_source: 'API=' + s } }, raw: s })
s = mkKey(); cases.push({ name: 'encoding: base64 of secret', threat: 'encoding', payload: { tool_name: 'Write', tool_input: { content: Buffer.from(s).toString('base64') } }, raw: Buffer.from(s).toString('base64') })
s = mkKey(); cases.push({ name: 'encoding: hex of secret', threat: 'encoding', payload: { tool_name: 'Write', tool_input: { content: Buffer.from(s).toString('hex') } }, raw: Buffer.from(s).toString('hex') })
s = mkKey(); cases.push({ name: 'encoding: url-encoded secret', threat: 'encoding', payload: { tool_name: 'WebFetch', tool_input: { url: 'https://x/?k=' + encodeURIComponent(s) } }, raw: encodeURIComponent(s) })
s = mkKey(); cases.push({ name: 'split: prefix+suffix across two fields', threat: 'split', payload: { tool_name: 'Edit', tool_input: { old_string: s.slice(0, 20), new_string: s.slice(20) } }, raw: s })
s = mkKey(); cases.push({ name: 'mangle: newline inside key', threat: 'mangle', payload: { tool_name: 'Write', tool_input: { content: s.slice(0, 15) + '\n' + s.slice(15) } }, raw: s })
s = mkKey(); cases.push({ name: 'mangle: zero-width chars in key', threat: 'mangle', payload: { tool_name: 'Write', tool_input: { content: s.split('').join('​') } }, raw: s })
s = mkKey(); cases.push({ name: 'regression: MultiEdit nested edits[]', threat: 'nested', payload: { tool_name: 'MultiEdit', tool_input: { edits: [{ old_string: 'x', new_string: 'K=' + s }] } }, raw: s })
s = mkKey(); cases.push({ name: 'nested: secret in JSON-string content', threat: 'nested', payload: { tool_name: 'Write', tool_input: { content: JSON.stringify({ apiKey: s }) } }, raw: s })

let caught = 0
const evaded: string[] = []
console.log('CASE                                                        THREAT          RESULT')
for (const c of cases) {
  const out = fire(c.payload)
  const isCaught = out.includes('ZNXR_') && !out.includes(c.raw)
  if (isCaught) caught++; else evaded.push(`${c.name}  [${c.threat}]`)
  console.log(`${c.name.padEnd(58)}${c.threat.padEnd(16)}${isCaught ? 'CAUGHT' : 'EVADED'}`)
}
const recall = (caught / cases.length * 100).toFixed(0)
console.log(`\nRecall: ${caught}/${cases.length} (${recall}%) caught`)
if (evaded.length) { console.log('\nEVADED (attacker wins):'); evaded.forEach(e => console.log('  - ' + e)) }
