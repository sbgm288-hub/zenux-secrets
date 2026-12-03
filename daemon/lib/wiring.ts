// Which Zenux install paths are live on this machine — and whether more than one is (#242).
//
// Zenux ships two independent wirings and they are NOT alternatives that happen to overlap:
//
//   1. the CLI install — `znxr-connect` writes PreToolUse/PostToolUse entries into
//      ~/.claude/settings.local.json pointing at ~/.zenux/bin (the Go binary on the Pre path)
//   2. the Claude Code plugin — .claude-plugin/ + hooks/hooks.json, enabled via
//      `enabledPlugins` in ~/.claude/settings.json, running the vendored Node bundles
//
// Claude Code runs EVERY matching hook, so with both enabled one tool call that tokenizes one
// secret produces TWO INTERCEPTED rows (same token, different id) and pays both latencies —
// measured 2026-08-08 at Go pre 3ms + Node pre 108ms + Node post 101ms ≈ 313ms per tool call
// against 3ms for the CLI path alone. Nothing about it is visible to the user: interception
// still works, so the only symptom is that the audit log — the product's own evidence surface
// — double-counts, and every "N secrets intercepted" number is wrong by a factor of two.
//
// That is why this is detected rather than tolerated. There is no correct configuration in
// which both are on.
import * as fs from 'fs'
import * as os from 'os'
import * as path from 'path'

// A settings hook entry is Zenux's if any of its commands references our hook bundles. Same
// shape used by znxr-connect's isZenux and znxr-verify's checkHookWired — kept independent
// here on purpose: this module must be importable without side effects (znxr-connect calls
// main() at import time).
function entryIsZenux(e: any): boolean {
  return Array.isArray(e?.hooks) &&
    e.hooks.some((h: any) => typeof h?.command === 'string' && /znxr-(post-|prompt-)?hook(\.(js|ts))?\b/.test(h.command))
}

function readJson(p: string): any {
  try { return JSON.parse(fs.readFileSync(p, 'utf8')) } catch { return null }
}

export interface WiringState {
  /** Settings files that carry a Zenux hook entry (the CLI install path). */
  cliFiles: string[]
  /** `enabledPlugins` keys naming a Zenux plugin that is set to true, with the file each came from. */
  pluginKeys: { key: string; file: string }[]
  /** Both paths are live: every audit row is written twice and hook latency stacks. */
  doubled: boolean
}

/**
 * Inspect a ~/.claude directory and report which Zenux wirings are active.
 *
 * Both settings files are read because Claude Code merges them and either can carry either
 * kind of wiring — `enabledPlugins` normally lives in settings.json and the connector writes
 * hooks to settings.local.json, but neither is enforced, and a check that only looked where
 * we happen to write would miss a user who moved things.
 */
export function detectWiring(claudeDir = path.join(os.homedir(), '.claude')): WiringState {
  const files = ['settings.json', 'settings.local.json'].map(f => path.join(claudeDir, f))
  const cliFiles: string[] = []
  const pluginKeys: { key: string; file: string }[] = []

  for (const file of files) {
    const s = readJson(file)
    if (!s || typeof s !== 'object') continue

    const pre = s?.hooks?.PreToolUse
    const post = s?.hooks?.PostToolUse
    const hasOurs = [pre, post].some(a => Array.isArray(a) && a.some(entryIsZenux))
    if (hasOurs) cliFiles.push(file)

    const enabled = s?.enabledPlugins
    if (enabled && typeof enabled === 'object') {
      for (const [key, on] of Object.entries(enabled)) {
        // Match the plugin by name, not by the full `name@marketplace` string — the
        // marketplace half depends on how the user added it and is not ours to predict.
        if (on === true && /(^|[^a-z0-9-])zenux-secrets(@|$)/i.test(key)) pluginKeys.push({ key, file })
      }
    }
  }

  return { cliFiles, pluginKeys, doubled: cliFiles.length > 0 && pluginKeys.length > 0 }
}

/**
 * The operator-facing explanation of a doubled install, or '' when the wiring is fine.
 * Names the exact keys and files to edit — a warning that says "you have both" without
 * saying which line to delete just moves the problem.
 */
export function doubleWiringMessage(w: WiringState): string {
  if (!w.doubled) return ''
  const keys = w.pluginKeys.map(p => `"${p.key}" in ${p.file}`).join(', ')
  return [
    'BOTH Zenux install paths are active — the CLI hooks AND the Claude Code plugin.',
    `  CLI hooks:  ${w.cliFiles.join(', ')}`,
    `  plugin:     ${keys}`,
    'Claude Code runs every matching hook, so each intercepted secret is written to the audit',
    'log TWICE (same token, different id) and every tool call pays both hook latencies',
    '(~313ms against 3ms for the CLI path alone). Interception still works; the counts lie.',
    'Keep ONE. The CLI path is the faster one (Go, 3ms vs the plugin bundle\'s Node, 108ms):',
    `  set ${w.pluginKeys.map(p => `"${p.key}": false`).join(' / ')} and restart Claude Code.`,
    'To dogfood the plugin instead, leave it true and remove the znxr-hook entries from',
    `  ${w.cliFiles.join(', ')}. Hooks load at session start, so restart either way.`,
  ].join('\n')
}
