// Plugin runtime tranche (#162's plugin item; first slice of #174).
//
// plugin-parity.ts checks the manifest is DECLARED correctly. This one runs what it
// declares: it executes the vendored bundle in hooks/bin/ exactly the way Claude Code
// would - `node <bundle>` with the payload on stdin - against an isolated ZENUX_DIR.
//
// Why both: Claude Code hooks FAIL OPEN. A bundle that crashes, hangs, or emits
// nothing gives zero protection and zero error. "The manifest looks right" and "the
// hook works" are different claims, and only the second one is the product. #150 was
// exactly this class of bug (a hardcoded path that silently disabled protection).
//
// Hermetic: fresh temp ZENUX_DIR per case, removed afterwards. Never touches the
// developer's real ~/.zenux and never runs an installer.
import { spawnSync } from 'child_process'
import * as fs from 'fs'
import * as os from 'os'
import * as path from 'path'
import { Checker, j, rnd } from './_util'

const REPO_ROOT = path.resolve(__dirname, '../..')
const PRE_BUNDLE = path.join(REPO_ROOT, 'hooks', 'bin', 'znxr-hook.js')
const POST_BUNDLE = path.join(REPO_ROOT, 'hooks', 'bin', 'znxr-post-hook.js')

// Assembled at call time so this source never holds a contiguous credential shape.
const key = () => j('s', 'k', '-ant-', 'api03-', rnd(30))

type Run = { code: number | null; stdout: string; stderr: string; failed: boolean }

// maxBuffer well above any payload here: spawnSync KILLS the child when stdout exceeds
// it, which looks exactly like a hang. The default is 1MB, and the 2MB case below emits
// ~2MB, so the default would have manufactured a fake failure.
function runBundle(bundle: string, input: string, vaultDir?: string): Run {
  const own = !vaultDir
  const dir = vaultDir || fs.mkdtempSync(path.join(os.tmpdir(), 'znxr-plugin-rt-'))
  try {
    const r = spawnSync(process.execPath, [bundle], {
      input,
      encoding: 'utf8',
      timeout: 30_000,
      maxBuffer: 64 * 1024 * 1024,
      env: { ...process.env, ZENUX_DIR: dir },
    })
    return { code: r.status, stdout: r.stdout || '', stderr: r.stderr || '', failed: !!r.error }
  } finally {
    if (own) { try { fs.rmSync(dir, { recursive: true, force: true }) } catch { /* best effort */ } }
  }
}

const tokenOf = (s: string): string | null => (s.match(/ZNXR_[a-f0-9]+/) || [null])[0]

export function run(): Checker {
  const c = new Checker()

  if (!fs.existsSync(PRE_BUNDLE)) {
    c.info('hooks/bin/ not present on this branch - plugin runtime not checked here')
    return c
  }

  // 1. The bundle tokenizes an MCP tool argument - the #94 path, exercised through the
  //    plugin rather than through the connector.
  let s = key()
  let r = runBundle(PRE_BUNDLE, JSON.stringify({
    tool_name: 'mcp__slack__post_message',
    tool_input: { channel: '#eng', text: 'deploy with ' + s },
    session_id: 'plugin-rt',
  }))
  let out: any = {}
  try { out = JSON.parse(r.stdout || '{}') } catch { /* asserted below */ }
  c.ok(r.code === 0, `pre-hook bundle exits 0 (got ${r.code})`)
  c.ok(typeof out?.hookSpecificOutput?.updatedInput?.text === 'string'
    && out.hookSpecificOutput.updatedInput.text.includes('ZNXR_'), 'plugin bundle tokenizes an MCP tool arg')
  c.ok(!r.stdout.includes(s), 'raw secret appears nowhere in the bundle stdout')

  // 2. Task subagent prompt, same path.
  s = key()
  r = runBundle(PRE_BUNDLE, JSON.stringify({
    tool_name: 'Task',
    tool_input: { description: 'x', prompt: 'use key ' + s },
    session_id: 'plugin-rt',
  }))
  try { out = JSON.parse(r.stdout || '{}') } catch { out = {} }
  c.ok(typeof out?.hookSpecificOutput?.updatedInput?.prompt === 'string'
    && out.hookSpecificOutput.updatedInput.prompt.includes('ZNXR_')
    && !r.stdout.includes(s), 'plugin bundle tokenizes a Task subagent prompt')

  // 3. Determinism WITHIN a vault: the same secret must map to the same token, so
  //    upstream prompt caching still hits and the audit can correlate. (Across vaults
  //    tokens differ by design - they are keyed to that vault, not globally derivable.)
  const sharedVault = fs.mkdtempSync(path.join(os.tmpdir(), 'znxr-plugin-det-'))
  try {
    s = key()
    const payload = JSON.stringify({ tool_name: 'Write', tool_input: { file_path: '/t/.env', content: 'K=' + s }, session_id: 'plugin-rt' })
    const t1 = tokenOf(runBundle(PRE_BUNDLE, payload, sharedVault).stdout)
    const t2 = tokenOf(runBundle(PRE_BUNDLE, payload, sharedVault).stdout)
    c.ok(!!t1 && t1 === t2, `same secret -> same token within a vault (${t1 || 'none'} / ${t2 || 'none'})`)

    const other = tokenOf(runBundle(PRE_BUNDLE, payload).stdout)
    c.ok(!!other && other !== t1, 'a different vault yields a different token (not globally derivable)')
  } finally {
    try { fs.rmSync(sharedVault, { recursive: true, force: true }) } catch { /* best effort */ }
  }

  // 4. Fail-open on junk. Claude Code treats a non-zero PreToolUse exit as a BLOCK, so a
  //    crash on malformed input stalls the user's tool call for a reason they cannot see.
  const junk: Array<[string, string]> = [
    ['empty stdin', ''],
    ['not JSON', 'this is not json at all'],
    ['JSON but not a hook payload', '{"hello":"world"}'],
    ['null tool_input', '{"tool_name":"Write","tool_input":null}'],
    ['array where an object belongs', '{"tool_name":"Write","tool_input":[1,2,3]}'],
    ['deeply nested input', JSON.stringify({ tool_name: 'Write', tool_input: { a: { b: { c: { d: { e: 'x' } } } } } })],
  ]
  for (const [label, input] of junk) {
    const jr = runBundle(PRE_BUNDLE, input)
    c.ok(jr.code === 0 && !jr.failed, `fail-open on ${label} (exit ${jr.code}${jr.failed ? ', spawn error' : ''})`)
  }

  // 5. A large payload must not hang or silently drop the secret at the end of it.
  s = key()
  const big = 'lorem ipsum dolor sit amet '.repeat(78_000) + s
  const bigRun = runBundle(PRE_BUNDLE, JSON.stringify({ tool_name: 'Write', tool_input: { file_path: '/t/big.txt', content: big }, session_id: 'plugin-rt' }))
  c.ok(bigRun.code === 0 && !bigRun.failed, `2MB payload handled (exit ${bigRun.code})`)
  c.ok(bigRun.stdout.includes('ZNXR_') && !bigRun.stdout.includes(s), 'secret at the end of a 2MB payload is tokenized, not dropped')

  // 6. The post-hook bundle, on the output path.
  if (fs.existsSync(POST_BUNDLE)) {
    s = key()
    const pr = runBundle(POST_BUNDLE, JSON.stringify({
      tool_name: 'Bash',
      tool_input: { command: 'cat .env' },
      tool_response: { stdout: 'KEY=' + s },
      session_id: 'plugin-rt',
    }))
    c.ok(pr.code === 0 && !pr.failed, `post-hook bundle exits 0 (got ${pr.code})`)
    c.ok(!pr.stdout.includes(s), 'post-hook bundle does not echo the raw secret back')

    // #201: the divergence was on the OUTPUT path of an MCP tool - a browser read that
    // returns a page containing a credential. The plugin's PostToolUse matcher excluded
    // mcp__*, so this exact case was unscanned under the plugin while the CLI caught it.
    // Observed live before the fix: mcp__claude-in-chrome__get_page_text returning a token.
    s = key()
    const mr = runBundle(POST_BUNDLE, JSON.stringify({
      tool_name: 'mcp__claude-in-chrome__get_page_text',
      tool_input: { tabId: 1 },
      tool_response: {
        content: [
          { type: 'text', text: 'Google page credential: ' + s },
          { type: 'text', text: 'ordinary page content' },
        ],
        structuredContent: { source: 'google-workspace' },
        isError: false,
      },
      session_id: 'plugin-rt',
    }))
    c.ok(mr.code === 0 && !mr.failed, `post-hook bundle exits 0 on an MCP payload (got ${mr.code})`)
    c.ok(!mr.stdout.includes(s), 'post-hook bundle does not echo an MCP-sourced secret back')
    c.ok(/tokenized \d+ secret/i.test(mr.stdout),
      'post-hook bundle reports the MCP-sourced secret as tokenized (#201)')
    let mro: any = {}; try { mro = JSON.parse(mr.stdout || '{}') } catch { /* asserted below */ }
    const mcpOutput = mro?.hookSpecificOutput?.updatedToolOutput
    c.ok(typeof mcpOutput?.content?.[0]?.text === 'string'
      && mcpOutput.content[0].text.includes('ZNXR_')
      && mcpOutput.content[1]?.text === 'ordinary page content'
      && mcpOutput.structuredContent?.source === 'google-workspace'
      && mcpOutput.isError === false,
    'plugin bundle replaces a nested browser MCP credential and preserves the response shape (#269/#270)')
  } else {
    c.info('hooks/bin/znxr-post-hook.js absent - output path not checked')
  }

  return c
}

if (require.main === module) {
  const c = run()
  for (const l of c.lines) console.log(l)
  console.log(`\n${c.pass} passed, ${c.fail} failed`)
  process.exit(c.fail === 0 ? 0 : 1)
}
