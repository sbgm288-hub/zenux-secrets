// The tool matchers Zenux registers with Claude Code, and the one exception list.
//
// These live here rather than inside znxr-connect.ts because that module calls main() at
// import time — a test that imported it to read the matcher would run the real connector
// and rewrite the user's ~/.claude/settings.local.json. A security-critical constant has to
// be readable without side effects.
//
// #94: the matcher used to be an allowlist — 'Write|Edit|MultiEdit|Bash|WebFetch'. Anything
// outside it was never scanned: every mcp__* tool, Task (subagents), NotebookEdit. An MCP
// tool can transmit anywhere and a Task prompt carries straight into another context, so
// those were the two worst tools to leave out. znxr-hook.ts already argues for
// deny-by-default *within* a payload; the tool selection itself has to be deny-by-default
// too, or the careful in-payload walk never runs.

// '*' is Claude Code's "every tool" matcher (see matcherCoversTool in znxr-verify.ts).
export const PRE_MATCHER = '*'
export const POST_MATCHER = '*'

// Tools that are exempt from INPUT rewriting.
//
// This is not a hole in deny-by-default. PreToolUse tokenization exists to stop a secret
// being written to disk or put on the wire. A pure read/search tool does neither: its
// arguments are paths and patterns, and rewriting them has no security benefit while
// actively breaking the call — grepping for a key you are trying to locate would have the
// pattern swapped for a token and silently match nothing.
//
// Anything that can write, execute, or transmit must NOT be listed here. When in doubt,
// leave a tool out of this list: the cost of scanning is a wasted pass, the cost of
// skipping is a missed secret.
export const INPUT_SCAN_EXEMPT = new Set([
  'Read',
  'Glob',
  'Grep',
  'TodoWrite',
  'NotebookRead',
])

export function shouldScanInput(toolName: string): boolean {
  return !INPUT_SCAN_EXEMPT.has(toolName)
}
