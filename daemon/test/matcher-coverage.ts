// #94 regression: the PreToolUse matcher must be deny-by-default.
//
// The pre-#94 matcher was 'Write|Edit|MultiEdit|Bash|WebFetch'. Every mcp__* tool, Task
// (subagents) and NotebookEdit fell outside it, so their arguments were never scanned — the
// hook was never even invoked for them. This asserts the shipped matcher covers every tool
// that can write, execute or transmit, using Claude Code's own matcher semantics
// (matcherCoversTool), and that the one exemption list stays limited to read/search tools.
import { PRE_MATCHER, POST_MATCHER, shouldScanInput, INPUT_SCAN_EXEMPT } from '../lib/hook-matchers'
// eslint-disable-next-line @typescript-eslint/no-var-requires
const { matcherCoversTool } = require('../znxr-verify')

let pass = 0, fail = 0
const check = (cond: boolean, msg: string) => {
  console.log(`${cond ? 'PASS' : 'FAIL'}  ${msg}`)
  cond ? pass++ : fail++
}

// Tools that can persist or transmit. Every one of these must reach the hook.
const MUST_COVER = [
  'Write', 'Edit', 'MultiEdit', 'Bash', 'WebFetch',       // the pre-#94 set — no regression
  'NotebookEdit',                                          // writes to disk
  'Task',                                                  // prompt carries into a subagent context
  'mcp__github__create_issue',                             // MCP: can transmit anywhere
  'mcp__slack__post_message',
  'mcp__plugin_claude-mem_mcp-search__search',             // real MCP name shape, with dashes
  'BashOutput', 'KillShell',                               // shell-adjacent
  'WebSearch',
  'SomeToolClaudeCodeAddsNextYear',                        // the point of deny-by-default
]

for (const tool of MUST_COVER) {
  check(matcherCoversTool(PRE_MATCHER, tool), `PreToolUse matcher covers ${tool}`)
}
check(matcherCoversTool(POST_MATCHER, 'mcp__github__create_issue'), 'PostToolUse matcher covers MCP tools')

// The exemption list is the only allowlist left, so it must stay small and must never
// contain anything that can write, execute or transmit.
const MUST_NOT_BE_EXEMPT = ['Write', 'Edit', 'MultiEdit', 'Bash', 'WebFetch', 'NotebookEdit', 'Task', 'mcp__x__y']
for (const tool of MUST_NOT_BE_EXEMPT) {
  check(shouldScanInput(tool), `${tool} is scanned (not exempt)`)
}
check(!shouldScanInput('Grep'), 'Grep is exempt (rewriting a search pattern breaks the search, protects nothing)')
check(INPUT_SCAN_EXEMPT.size <= 6, `exemption list stays small (${INPUT_SCAN_EXEMPT.size} entries)`)

// #214: #184 one layer down. `zenux verify` proved a tool was wired by inspecting the
// MATCHER only — it knew nothing about INPUT_SCAN_EXEMPT, so moving a write-capable tool
// into the exemption list would leave the flagship trust artifact printing PASS while that
// tool's writes flowed raw. The two halves must agree: a tool verify vouches for has to be
// both reachable (matcher) and actually scanned (not exempt).
//
// With the matcher at '*' (#201) the first half is trivially true, so this reads as
// redundant today. Its value is as the regression guard for the day the matcher is narrowed
// again — that is precisely when the halves can disagree with no visible symptom.
for (const tool of ['Write', 'Edit', 'MultiEdit', 'Bash', 'WebFetch']) {
  const vouched = matcherCoversTool(PRE_MATCHER, tool)
  check(vouched && shouldScanInput(tool), `zenux verify vouches for ${tool} AND the hook actually scans it (#184 parity)`)
}

// Go/TS parity. The shipped PreToolUse hook is the Go binary, so a TS-only exemption list
// would be decorative. #122 was exactly this class of bug (detector drift between the two
// runtimes), so assert the two lists are identical rather than trusting a comment.
{
  const fs = require('fs') as typeof import('fs')
  const path = require('path') as typeof import('path')
  const goSrc = fs.readFileSync(path.resolve(__dirname, '..', 'hook-go', 'main.go'), 'utf8')
  const block = goSrc.match(/var inputScanExempt = map\[string\]bool\{([\s\S]*?)\}/)
  const goSet = new Set(block ? [...block[1].matchAll(/"([^"]+)"\s*:\s*true/g)].map(m => m[1]) : [])
  const tsSet = new Set(INPUT_SCAN_EXEMPT)
  const same = block !== null && goSet.size === tsSet.size && [...tsSet].every(t => goSet.has(t))
  check(same, `Go inputScanExempt matches TS INPUT_SCAN_EXEMPT (go=${[...goSet].sort().join(',') || 'NOT FOUND'})`)
}

console.log(`\n${pass}/${pass + fail} passed`)
process.exit(fail === 0 ? 0 : 1)
