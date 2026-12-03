// Plugin/CLI matcher parity (#177, retargeted for #94/#201).
//
// Two install paths wire the same hooks from different files: the CLI connector
// (daemon/znxr-connect.ts) and the plugin manifest (hooks/hooks.json). The hook
// binary is tool-agnostic - deepTokenize walks every string at any depth - but the
// MATCHER decides whether Claude Code invokes the hook at all. So a matcher that is
// narrower in one path is a silent, path-specific bypass with no visible symptom,
// because Claude Code hooks fail OPEN.
//
// That is exactly what happened twice. #177: the connector covered mcp__*/Task/
// NotebookEdit while hooks.json kept the old list. #201: #94 moved BOTH connector
// matchers to '*' (deny-by-default) and hooks.json again lagged - its PostToolUse
// matcher had no mcp__ alternative at all, so an MCP tool returning a secret in its
// OUTPUT went unscanned under the plugin while the CLI caught it.
//
// The original version of this test string-compared matcher alternatives, which the
// move to '*' broke on both sides: '*' contains no literal 'mcp__' to grep for, and
// splitting it on '|' yields nothing to superset-compare. So it now checks what
// actually matters - does this matcher CAUSE THE HOOK TO RUN for tool X - using the
// same matcherCoversTool() the connector's own verifier uses, against the real
// exported constants rather than a regex scrape of the connector source.
//
// Skips (with a note, not a failure) when hooks/hooks.json is absent, since the
// plugin manifest lives on the plugin branch until it merges.
import * as fs from 'fs'
import * as path from 'path'
import { Checker } from './_util'
import { PRE_MATCHER, POST_MATCHER, INPUT_SCAN_EXEMPT } from '../lib/hook-matchers'
import { matcherCoversTool } from '../znxr-verify'

const REPO_ROOT = path.resolve(__dirname, '../..')
const PLUGIN_HOOKS = path.join(REPO_ROOT, 'hooks', 'hooks.json')

// Tools that must reach the hook on BOTH paths. The first three are the #94 tools -
// named explicitly so this still fails if someone narrows both sides together, which
// a pure CLI-vs-plugin comparison would happily call "in parity". The rest are the
// ordinary write/execute/transmit surface.
const MUST_COVER = [
  'mcp__claude-in-chrome__get_page_text',
  'mcp__slack__post_message',
  'Task',
  'NotebookEdit',
  'Write',
  'Edit',
  'Bash',
  'WebFetch',
]

export function run(): Checker {
  const c = new Checker()

  if (!fs.existsSync(PLUGIN_HOOKS)) {
    c.info('hooks/hooks.json not present on this branch - plugin parity not checked here')
    return c
  }

  let manifest: any
  try {
    manifest = JSON.parse(fs.readFileSync(PLUGIN_HOOKS, 'utf8'))
  } catch (e) {
    c.ok(false, `hooks/hooks.json is not valid JSON: ${(e as Error).message}`)
    return c
  }

  const entriesFor = (evt: string): any[] => (manifest?.hooks?.[evt] ?? [])
  // A tool is covered if ANY entry for that event has a matcher covering it - Claude Code
  // runs every matching entry, so coverage is the union, not the first hit.
  const pluginCovers = (evt: string, tool: string): boolean =>
    entriesFor(evt).some((e: any) => matcherCoversTool(String(e?.matcher ?? ''), tool))

  c.ok(entriesFor('PreToolUse').length > 0, 'plugin declares a PreToolUse entry')
  c.ok(entriesFor('PostToolUse').length > 0, 'plugin declares a PostToolUse entry')
  // #194: the prompt boundary is the one surface no tool matcher can reach. A plugin install
  // that ships the tool hooks but not this one looks complete and leaves the most common way a
  // secret meets an agent — a paste into the chat — entirely unguarded.
  c.ok(entriesFor('UserPromptSubmit').length > 0, 'plugin declares a UserPromptSubmit entry (#194)')

  // 1. Parity: nothing the CLI's matcher reaches may be unreachable under the plugin's.
  //    Checked per tool rather than per matcher string, so '*' vs an explicit list is
  //    compared on behaviour instead of on spelling.
  for (const [evt, cliMatcher] of [['PreToolUse', PRE_MATCHER], ['PostToolUse', POST_MATCHER]] as const) {
    const missing = MUST_COVER.filter(t => matcherCoversTool(cliMatcher, t) && !pluginCovers(evt, t))
    c.ok(missing.length === 0,
      `plugin ${evt} reaches every tool the CLI does${missing.length ? ` - MISSING: ${missing.join(', ')}` : ''}`)
  }

  // 2. The #94 tools by name, so narrowing BOTH sides at once still fails here.
  for (const tool of MUST_COVER) {
    c.ok(pluginCovers('PreToolUse', tool), `plugin PreToolUse reaches ${tool} (#94)`)
  }
  // The output path is where #201 actually diverged - assert it separately and loudly.
  for (const tool of MUST_COVER) {
    c.ok(pluginCovers('PostToolUse', tool), `plugin PostToolUse reaches ${tool} (#201)`)
  }

  // 3. The read/search carve-out belongs INSIDE the hook (INPUT_SCAN_EXEMPT), never in the
  //    manifest matcher. If someone "optimises" hooks.json by excluding Read/Grep there, the
  //    two paths drift again and the exemption stops being a single source of truth.
  for (const tool of INPUT_SCAN_EXEMPT) {
    c.ok(pluginCovers('PreToolUse', tool),
      `plugin PreToolUse still reaches ${tool} - exemption is enforced in-hook, not in the matcher`)
  }

  // 4. Every hook command must be plugin-root-relative. An absolute developer path
  //    silently disables protection for everyone else - the bug #150 fixed - and
  //    Claude Code hooks fail OPEN, so there is no error to notice.
  const allCommands: string[] = []
  for (const evt of Object.keys(manifest?.hooks ?? {})) {
    for (const entry of entriesFor(evt)) {
      for (const h of (entry?.hooks ?? [])) allCommands.push(String(h?.command ?? ''))
    }
  }
  c.ok(allCommands.length > 0, `plugin declares hook commands (${allCommands.length})`)
  const unrooted = allCommands.filter(cmd => !cmd.includes('${CLAUDE_PLUGIN_ROOT}'))
  c.ok(unrooted.length === 0,
    `every plugin hook command is \${CLAUDE_PLUGIN_ROOT}-rooted${unrooted.length ? ` - BAD: ${unrooted.join(' ; ')}` : ''}`)
  const absolute = allCommands.filter(cmd => /(^|["\s])([A-Za-z]:\\|\/home\/|\/Users\/)/.test(cmd))
  c.ok(absolute.length === 0,
    `no absolute developer path in plugin hook commands${absolute.length ? ` - BAD: ${absolute.join(' ; ')}` : ''}`)

  // 5. The referenced bundles must actually exist, or the plugin fails open on install.
  for (const cmd of allCommands) {
    const m = cmd.match(/\$\{CLAUDE_PLUGIN_ROOT\}\/([^"']+)/)
    if (!m) continue
    const rel = m[1]
    c.ok(fs.existsSync(path.join(REPO_ROOT, rel)), `plugin ships ${rel}`)
  }

  return c
}

if (require.main === module) {
  const c = run()
  for (const l of c.lines) console.log(l)
  console.log(`\n${c.pass} passed, ${c.fail} failed`)
  process.exit(c.fail === 0 ? 0 : 1)
}
