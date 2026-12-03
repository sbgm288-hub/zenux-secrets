// Drive a few realistic tool calls THROUGH the real znxr-hook.ts so the daemon
// broadcasts genuine INTERCEPTED events to the dashboard. Fake secrets assembled
// at runtime (gate-safe). Run with the SAME ZENUX_DIR as the daemon.
import { spawnSync } from 'child_process'
import * as path from 'path'

const j = (...p: string[]) => p.join('')
const hook = path.resolve(__dirname, 'znxr-hook.ts')
const tsnode = path.resolve(__dirname, 'node_modules/.bin/ts-node')

const calls = [
  { tool: 'Bash',  field: 'command', value: `curl -H "Authorization: Bearer ${j('s','k','-','ant','-','api03-','FAKEdeadbeef0123456789ABCDEFghij')}" https://api.anthropic.com` },
  { tool: 'Write', field: 'content', value: `STRIPE_KEY=${j('s','k','_','live_','FAKE0123456789abcdefXYZ')}\n` },
  { tool: 'Bash',  field: 'command', value: `aws configure set aws_access_key_id ${j('A','K','IA','FAKE0123456789AB')}` },
  { tool: 'Write', field: 'content', value: `slack_token: ${j('xox','b','-','FAKE-0123456789-abcdefghij')}` },
]

for (const c of calls) {
  const payload = JSON.stringify({ session_id: 'seed', tool_name: c.tool, tool_input: { [c.field]: c.value } })
  const r = spawnSync(tsnode, ['--transpile-only', hook], { input: payload, encoding: 'utf8' })
  const out = JSON.parse(r.stdout || '{}')
  const got = out?.hookSpecificOutput?.updatedInput?.[c.field] || ''
  console.log(`${c.tool}/${c.field}: tokenized=${got.includes('ZNXR_')} secretGone=${!got.includes(c.value)}`)
}
console.log('seeded', calls.length, 'real interception events')
