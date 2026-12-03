// #261: the PostToolUse hook must only claim Zenux rewrote a file when Zenux actually did.
//
// The #196 warning is the one message that reaches the user directly (`systemMessage` is
// rendered by Claude Code itself, not relayed by the model) and it ends in an instruction to
// run `zenux restore --all`, which rewrites files. Firing it on a file Zenux never touched is
// therefore not cosmetic: it is a false claim about the user's own disk, attached to a
// destructive-sounding remedy. It fired on `Read` — a tool that writes nothing, and one of
// the five the PreToolUse gate deliberately exempts — for any file that merely MENTIONS a
// `ZNXR_` token: documentation, a test fixture, this repo's own landing page.
//
// Runs the hook as a real process over stdin/stdout, exactly as Claude Code invokes it, and
// runs the same cases against the vendored plugin bundle when it is present — the bundle is a
// copy of the daemon and copies rot (#151/#204), so a source-only test would let the plugin
// ship the false claim this test exists to prevent.
import { spawnSync } from 'child_process'
import * as fs from 'fs'
import * as os from 'os'
import * as path from 'path'

let pass = 0, fail = 0
const check = (cond: boolean, msg: string) => {
  console.log(`${cond ? 'PASS' : 'FAIL'}  ${msg}`)
  cond ? pass++ : fail++
}

const SRC = path.resolve(__dirname, '..', 'znxr-post-hook.ts')
const BUNDLE = path.resolve(__dirname, '..', '..', 'hooks', 'bin', 'znxr-post-hook.js')
const TSNODE = path.resolve(__dirname, '..', 'node_modules', '.bin', 'ts-node')

const TOKEN = 'ZNXR_' + 'a1b2c3d4e5f60718293a4b5c'

interface Out { json: any; raw: string }

function runPost(impl: 'src' | 'bundle', payload: unknown, dir: string): Out {
  const spec = impl === 'bundle'
    ? { cmd: process.execPath, args: [BUNDLE] }
    : { cmd: TSNODE, args: ['--transpile-only', SRC] }
  const r = spawnSync(spec.cmd, spec.args, {
    input: JSON.stringify(payload),
    encoding: 'utf8',
    env: { ...process.env, ZENUX_DIR: dir },
  })
  const raw = r.stdout || ''
  let json: any = null
  try { json = JSON.parse(raw) } catch { /* the caller asserts on raw */ }
  return { json, raw }
}

// A ZENUX_DIR whose audit says Zenux wrote tokens into `owned`, and nothing at all about
// `foreign`. Both files hold a token on disk — that is the whole point: the content test
// cannot tell them apart, only the audit can.
function fixture(): { dir: string; owned: string; foreign: string } {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'znxr-claim-'))
  const work = fs.mkdtempSync(path.join(os.tmpdir(), 'znxr-claim-work-'))

  const owned = path.join(work, '.env')
  const foreign = path.join(work, 'README.md')
  fs.writeFileSync(owned, `ANTHROPIC_API_KEY=${TOKEN}\nPORT=3000\n`)
  fs.writeFileSync(foreign, `Zenux swaps your key for a token like ${TOKEN} before the tool runs.\n`)

  fs.writeFileSync(path.join(dir, 'audit.jsonl'),
    JSON.stringify({ ts: new Date().toISOString(), event: 'INTERCEPTED', tool: 'Write', targetPath: owned }) + '\n')

  return { dir, owned, foreign }
}

const says = (o: Out) => ({
  toModel: String(o.json?.hookSpecificOutput?.additionalContext || ''),
  toUser: String(o.json?.systemMessage || ''),
})

function suite(impl: 'src' | 'bundle') {
  const tag = impl === 'src' ? 'source' : 'plugin bundle'

  // 1. The false positive itself: Read is not a write, and this file is not ours.
  {
    const { dir, foreign } = fixture()
    const s = says(runPost(impl, { tool_name: 'Read', tool_input: { file_path: foreign }, tool_response: 'ok' }, dir))
    check(!s.toUser.includes(foreign), `${tag}: Read of a token-mentioning file says nothing to the user`)
    check(!s.toModel.includes(foreign), `${tag}: Read of a token-mentioning file says nothing to the model`)
  }

  // 2. The same file reached by a writing tool is still not ours — authorship is the test,
  //    not the tool name. An Edit that changed some other line of a doc must stay silent.
  {
    const { dir, foreign } = fixture()
    const s = says(runPost(impl, { tool_name: 'Edit', tool_input: { file_path: foreign }, tool_response: 'ok' }, dir))
    check(!s.toUser.includes(foreign), `${tag}: Edit of a file Zenux never tokenized stays silent`)
  }

  // 3. The real case must be untouched — a fix that silences the true warning is worse than
  //    the bug, because #196 is the unexplained-401 that gets Zenux uninstalled.
  {
    const { dir, owned } = fixture()
    const s = says(runPost(impl, { tool_name: 'Write', tool_input: { file_path: owned }, tool_response: 'ok' }, dir))
    check(s.toUser.includes(owned), `${tag}: a genuinely tokenized file still warns the user directly (#196)`)
    check(s.toUser.includes('zenux restore --all'), `${tag}: the warning still names the recovery command`)
    check(s.toModel.includes(owned), `${tag}: the model is still told which file holds tokens (#196)`)
  }

  // 4. Restored file: audit still remembers it, but the token is gone, so the warning must
  //    stop. This is the property the original content test had and the fix must keep.
  {
    const { dir, owned } = fixture()
    fs.writeFileSync(owned, 'ANTHROPIC_API_KEY=sk-ant-real-value-here\nPORT=3000\n')
    const s = says(runPost(impl, { tool_name: 'Write', tool_input: { file_path: owned }, tool_response: 'ok' }, dir))
    check(!s.toUser.includes(owned), `${tag}: a restored file stops warning even though the audit remembers it`)
  }

  // 5. The recovery command the hook prints has to be the one the installer puts on PATH.
  //    `znxr-restore` is not a binary anywhere; only `zenux` is (#260).
  {
    const { dir, owned } = fixture()
    const s = says(runPost(impl, { tool_name: 'Write', tool_input: { file_path: owned }, tool_response: 'ok' }, dir))
    check(!/\bznxr-restore\b/.test(s.toUser + s.toModel), `${tag}: does not tell the user to run a command that is not on PATH`)
  }
}

suite('src')
if (fs.existsSync(BUNDLE)) suite('bundle')
else console.log('INFO  hooks/bin/znxr-post-hook.js absent — plugin bundle not checked')

console.log(`\n${fail === 0 ? 'PASS' : 'FAIL'} — ${pass} passed, ${fail} failed`)
process.exit(fail === 0 ? 0 : 1)
