// #242: both Zenux install paths active at once must be DETECTED, not tolerated.
//
// The failure this guards has no symptom a user can see: interception keeps working, so the
// only evidence is that audit rows arrive in pairs. Measured 2026-08-08 — one tool call, one
// secret, two INTERCEPTED rows with the same token and different ids, ~313ms of hooks instead
// of 3ms. Every count the dashboard prints is silently doubled from that moment on.
//
// Exercises detectWiring() against synthetic ~/.claude directories. Never reads the real one:
// the point is to assert behaviour on configurations this machine does not happen to have.
import * as fs from 'fs'
import * as os from 'os'
import * as path from 'path'
import { detectWiring, doubleWiringMessage } from '../lib/wiring'

let pass = 0, fail = 0
const check = (cond: boolean, msg: string) => {
  console.log(`${cond ? 'PASS' : 'FAIL'}  ${msg}`)
  cond ? pass++ : fail++
}

const CLI_HOOKS = {
  hooks: {
    PreToolUse: [{ matcher: '*', hooks: [{ type: 'command', command: '/home/u/.zenux/bin/znxr-hook' }] }],
    PostToolUse: [{ matcher: '*', hooks: [{ type: 'command', command: 'node /home/u/.zenux/bin/znxr-post-hook.js' }] }],
  },
}

function claudeDir(settings: any, local: any): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'znxr-wiring-'))
  if (settings !== null) fs.writeFileSync(path.join(dir, 'settings.json'), JSON.stringify(settings))
  if (local !== null) fs.writeFileSync(path.join(dir, 'settings.local.json'), JSON.stringify(local))
  return dir
}

// ── the defect itself ────────────────────────────────────────────────────────
{
  const d = claudeDir({ enabledPlugins: { 'zenux-secrets@zenux-secrets': true } }, CLI_HOOKS)
  const w = detectWiring(d)
  check(w.doubled, 'CLI hooks + enabled plugin is reported as doubled')
  check(w.cliFiles.length === 1 && w.pluginKeys.length === 1, 'both sides are named, one each')
  const msg = doubleWiringMessage(w)
  check(msg.includes('zenux-secrets@zenux-secrets') && msg.includes('settings.local.json'),
    'the message names the exact plugin key AND the settings file to edit')
  check(msg.includes('"zenux-secrets@zenux-secrets": false'),
    'the message contains the literal edit to make, not just a description of it')
}

// ── the configurations that are FINE — a warning that fires on a correct install
//    gets muted, so each single-path case has to stay silent ──────────────────
{
  const cliOnly = detectWiring(claudeDir({ enabledPlugins: { 'zenux-secrets@zenux-secrets': false } }, CLI_HOOKS))
  check(!cliOnly.doubled && cliOnly.cliFiles.length === 1, 'CLI hooks with the plugin DISABLED is not doubled')

  const pluginOnly = detectWiring(claudeDir({ enabledPlugins: { 'zenux-secrets@zenux-secrets': true } }, { hooks: {} }))
  check(!pluginOnly.doubled && pluginOnly.pluginKeys.length === 1, 'plugin alone is not doubled')

  const neither = detectWiring(claudeDir({}, {}))
  check(!neither.doubled && neither.cliFiles.length === 0, 'neither path wired is not doubled')

  const otherPlugin = detectWiring(claudeDir({ enabledPlugins: { 'claude-mem@thedotmack': true } }, CLI_HOOKS))
  check(!otherPlugin.doubled, "someone else's enabled plugin is not mistaken for ours")

  const foreignHook = detectWiring(claudeDir({}, {
    hooks: { PreToolUse: [{ matcher: '*', hooks: [{ type: 'command', command: 'node /opt/other/hook.js' }] }] },
  }))
  check(foreignHook.cliFiles.length === 0, "someone else's PreToolUse hook is not mistaken for ours")
}

// ── shapes that must not throw or silently return "clean" ────────────────────
{
  const missing = detectWiring(path.join(os.tmpdir(), 'znxr-wiring-does-not-exist-' + process.pid))
  check(!missing.doubled && missing.cliFiles.length === 0, 'a missing ~/.claude reports nothing wired, does not throw')

  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'znxr-wiring-bad-'))
  fs.writeFileSync(path.join(dir, 'settings.json'), '{ not json')
  fs.writeFileSync(path.join(dir, 'settings.local.json'), JSON.stringify(CLI_HOOKS))
  const broken = detectWiring(dir)
  check(broken.cliFiles.length === 1 && !broken.doubled,
    'an unparseable settings.json does not hide the CLI wiring found in settings.local.json')

  // The connector writes hooks to settings.json. The detector still reads settings.local.json
  // too: a leftover file there, or both wirings in one file, is the same doubled audit.
  const oneFile = detectWiring(claudeDir({ ...CLI_HOOKS, enabledPlugins: { 'zenux-secrets@zenux-secrets': true } }, null))
  check(oneFile.doubled, 'both wirings in a single settings.json is still doubled')
}

// The plugin is matched by name because the marketplace half of `name@marketplace` depends on
// how the user added it and is not ours to predict.
{
  const alt = detectWiring(claudeDir({ enabledPlugins: { 'zenux-secrets@some-other-marketplace': true } }, CLI_HOOKS))
  check(alt.doubled, 'the plugin is matched by name, not by the marketplace it was added from')
}

check(doubleWiringMessage(detectWiring(claudeDir({}, {}))) === '',
  'no message at all when the wiring is fine')

console.log(`\n${pass}/${pass + fail} passed`)
process.exit(fail === 0 ? 0 : 1)
