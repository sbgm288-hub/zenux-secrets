// #309 — is the gate still there, and is it the gate we installed?
//
// `install.sh` verifies `SHA256SUMS` once, at install time, and nothing ever looks again. So
// `rm ~/.zenux/bin/znxr-hook` removed the entire PreToolUse gate and every surface kept
// reporting healthy: `/api/status` computed `hooks` from whether a CONFIG FILE mentioned the
// hook, not from whether the binary it names still exists. Measured in a container against the
// shipped 0.2.4 artifact — the host invokes a missing path, gets no decision, and the call runs
// unprotected with nothing said.
//
// WHAT THIS IS: detection, and honest reporting of what was detected.
//
// WHAT THIS IS NOT: prevention. A process at the agent's UID can delete the binary AND rewrite
// SHA256SUMS beside it, because both sit in a directory that UID owns. Checking a manifest that
// the adversary can edit does not stop a deliberate attacker, and this file must never be
// described as though it does. It reliably catches the cases that actually happen — accidental
// deletion, a partial or interrupted upgrade, antivirus quarantine, a half-restored backup, and
// an opportunistic attacker who removes the gate without thinking about the manifest — and it
// makes `hooks: true` mean "the gate is present and matches what we installed" instead of
// "a config file mentions it".
//
// Prevention arrives with #282, where the binary is owned by a separate UID the agent cannot
// write. Until then this closes the observability half of the problem, which is the half that
// let it stay invisible.

import { createHash } from 'crypto'
import * as fs from 'fs'
import * as path from 'path'

export interface GateIntegrity {
  ok: boolean
  /**
   * False when this is not an installed bundle — i.e. the daemon is running straight from
   * `daemon/` source, where no manifest exists and none should. A dev checkout is not a damaged
   * install, and reporting it as one made the daemon emit a spurious GATE_INTEGRITY_FAILED row
   * on every developer startup (caught by daemon:watcher-liveness, which counts audit rows).
   *
   * The distinction is drawn on the VERSION file, matching lib/version.ts: build-tarball.sh
   * writes it into every bundle, so VERSION present + SHA256SUMS absent is a damaged install,
   * while both absent is simply source.
   */
  applicable: boolean
  checked: number
  missing: string[]
  modified: string[]
  reason: string | null
}

// The entrypoints that ARE the gate. A missing one of these is a protection outage, not a
// cosmetic file loss, so they are reported even when the manifest itself is unreadable.
const GATE_ENTRYPOINTS = ['znxr-hook', 'znxr-hook.js', 'znxr-post-hook.js', 'znxr-prompt-hook.js']

function sha256(file: string): string | null {
  try {
    return createHash('sha256').update(fs.readFileSync(file)).digest('hex')
  } catch {
    return null
  }
}

function parseManifest(binDir: string): Map<string, string> | null {
  let raw: string
  try {
    raw = fs.readFileSync(path.join(binDir, 'SHA256SUMS'), 'utf8')
  } catch {
    return null
  }
  const out = new Map<string, string>()
  for (const line of raw.split('\n')) {
    // `sha256sum` format: "<hex>  ./relative/path"
    const m = /^([0-9a-f]{64})\s+\.?\/?(.+)$/.exec(line.trim())
    if (m) out.set(m[2], m[1])
  }
  return out.size > 0 ? out : null
}

/**
 * Verify the installed gate against the manifest that shipped with it.
 *
 * `znxr-hook` is deliberately special-cased: `install.sh` copies the platform binary
 * (`znxr-hook-linux-amd64` and friends) to that name, so the manifest has no entry for it. It
 * is checked by matching ANY platform-binary digest in the manifest — which is what "this is
 * one of the binaries we shipped" actually means.
 */
export function checkGate(binDir: string): GateIntegrity {
  const isBundle = fs.existsSync(path.join(binDir, 'VERSION'))
  if (!isBundle && !fs.existsSync(path.join(binDir, 'SHA256SUMS'))) {
    return { ok: true, applicable: false, checked: 0, missing: [], modified: [], reason: null }
  }

  const missing: string[] = []
  const modified: string[] = []
  let checked = 0

  for (const name of GATE_ENTRYPOINTS) {
    if (!fs.existsSync(path.join(binDir, name))) missing.push(name)
  }

  const manifest = parseManifest(binDir)
  if (!manifest) {
    // No manifest is itself a finding: it ships in every bundle, so its absence means the
    // install is damaged or something removed it. Report rather than silently pass.
    return {
      ok: false,
      applicable: true,
      checked: 0,
      missing,
      modified,
      reason: 'SHA256SUMS is missing or unreadable — the installed gate cannot be verified',
    }
  }

  const platformDigests = new Set(
    [...manifest.entries()].filter(([f]) => /^znxr-hook-(linux|darwin)-/.test(f)).map(([, d]) => d),
  )

  for (const name of GATE_ENTRYPOINTS) {
    const full = path.join(binDir, name)
    if (!fs.existsSync(full)) continue
    const actual = sha256(full)
    if (actual === null) {
      modified.push(name) // present but unreadable is not healthy
      continue
    }
    checked++
    if (name === 'znxr-hook') {
      if (platformDigests.size > 0 && !platformDigests.has(actual)) modified.push(name)
      continue
    }
    const expected = manifest.get(name)
    if (expected && expected !== actual) modified.push(name)
  }

  const ok = missing.length === 0 && modified.length === 0
  return {
    ok,
    applicable: true,
    checked,
    missing,
    modified,
    reason: ok
      ? null
      : [
          missing.length ? `missing: ${missing.join(', ')}` : '',
          modified.length ? `does not match the installed manifest: ${modified.join(', ')}` : '',
        ]
          .filter(Boolean)
          .join('; '),
  }
}
