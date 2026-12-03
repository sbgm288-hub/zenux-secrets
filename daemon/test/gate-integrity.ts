// #309 — the gate must not be able to disappear silently.
//
// Before this, `/api/status` computed `hooks` from whether a CONFIG FILE mentioned the hook.
// Deleting ~/.zenux/bin/znxr-hook removed the entire PreToolUse gate and every surface still
// said healthy — measured in a container against the shipped 0.2.4 artifact.
//
// These tests assert detection only. A same-UID adversary can rewrite SHA256SUMS as easily as
// it can delete the binary, so this is not a boundary and the suite must not imply it is;
// prevention arrives with #282. What it does catch is the set of things that actually happen:
// accidental deletion, an interrupted upgrade, antivirus quarantine, a half-restored backup,
// and an attacker who removes the gate without thinking about the manifest.

import { createHash } from 'crypto'
import * as fs from 'fs'
import * as os from 'os'
import * as path from 'path'
import { Checker } from './_util'

export function run(): Checker {
  const c = new Checker()
  const { checkGate } = require('../lib/gate-integrity') as typeof import('../lib/gate-integrity')

  // Build a miniature but structurally real bin dir: the same entrypoint names and the same
  // manifest format build-tarball.sh emits (`sha256sum` output, "./"-prefixed paths).
  function makeBin(): string {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'znxr-gate-'))
    const files: Record<string, string> = {
      'znxr-hook-linux-amd64': 'native-binary-bytes',
      'znxr-hook.js': 'node hook bundle',
      'znxr-post-hook.js': 'node post hook bundle',
      'znxr-prompt-hook.js': 'node prompt hook bundle',
    }
    const lines: string[] = []
    for (const [name, body] of Object.entries(files)) {
      fs.writeFileSync(path.join(dir, name), body)
      lines.push(`${createHash('sha256').update(body).digest('hex')}  ./${name}`)
    }
    // install.sh copies the platform binary to `znxr-hook`; the manifest has no entry for that
    // name, which is exactly why checkGate special-cases it.
    fs.copyFileSync(path.join(dir, 'znxr-hook-linux-amd64'), path.join(dir, 'znxr-hook'))
    fs.writeFileSync(path.join(dir, 'SHA256SUMS'), lines.join('\n') + '\n')
    fs.writeFileSync(path.join(dir, 'VERSION'), '0.2.2') // marks this as an installed bundle
    return dir
  }

  // Healthy install — asserted first. A checker that flags a good install is worse than none.
  {
    const dir = makeBin()
    const r = checkGate(dir)
    c.ok(r.ok, 'a healthy install reports ok')
    c.ok(r.missing.length === 0 && r.modified.length === 0, 'healthy install flags nothing')
    c.ok(r.checked === 4, `all four gate entrypoints were actually hashed (got ${r.checked})`)
    c.ok(r.reason === null, 'no reason is set when healthy')
    fs.rmSync(dir, { recursive: true, force: true })
  }

  // The exact reproduction from the container: the gate is deleted.
  {
    const dir = makeBin()
    fs.unlinkSync(path.join(dir, 'znxr-hook'))
    const r = checkGate(dir)
    c.ok(!r.ok, 'deleting znxr-hook is detected')
    c.ok(r.missing.includes('znxr-hook'), 'the missing entrypoint is named')
    c.ok(/missing/.test(r.reason || ''), 'the reason says what is wrong, not just that something is')
    fs.rmSync(dir, { recursive: true, force: true })
  }

  // Swapped for a different binary — the case a manifest exists to catch.
  {
    const dir = makeBin()
    fs.writeFileSync(path.join(dir, 'znxr-hook'), 'attacker-supplied-binary')
    const r = checkGate(dir)
    c.ok(!r.ok, 'replacing znxr-hook with different bytes is detected')
    c.ok(r.modified.includes('znxr-hook'), 'the modified entrypoint is named')
    fs.rmSync(dir, { recursive: true, force: true })
  }

  // A Node bundle tampered with — same class, different entrypoint.
  {
    const dir = makeBin()
    fs.writeFileSync(path.join(dir, 'znxr-post-hook.js'), 'console.log("neutered")')
    const r = checkGate(dir)
    c.ok(!r.ok, 'modifying a Node hook bundle is detected')
    c.ok(r.modified.includes('znxr-post-hook.js'), 'the modified bundle is named')
    fs.rmSync(dir, { recursive: true, force: true })
  }

  // No manifest at all: damaged install, not a pass.
  {
    const dir = makeBin()
    fs.unlinkSync(path.join(dir, 'SHA256SUMS'))
    const r = checkGate(dir)
    c.ok(!r.ok, 'a missing manifest is reported, not treated as healthy')
    c.ok(/SHA256SUMS/.test(r.reason || ''), 'the reason names the manifest')
    fs.rmSync(dir, { recursive: true, force: true })
  }

  // Honest scope, asserted so nobody later mistakes this for a boundary: an adversary that
  // rewrites the manifest to match its own binary is NOT caught. This is a note, not a
  // failure — it is the documented limit of a same-UID integrity check, and #282 is the fix.
  {
    const dir = makeBin()
    const evil = 'attacker-supplied-binary'
    fs.writeFileSync(path.join(dir, 'znxr-hook'), evil)
    const digest = createHash('sha256').update(evil).digest('hex')
    fs.writeFileSync(path.join(dir, 'SHA256SUMS'), `${digest}  ./znxr-hook-linux-amd64\n`)
    const r = checkGate(dir)
    c.note(r.ok, 'a same-UID adversary that also rewrites SHA256SUMS defeats this check (#282 is the boundary)')
    fs.rmSync(dir, { recursive: true, force: true })
  }

  // A dev checkout is not a damaged install. Without this, the daemon emitted a spurious
  // GATE_INTEGRITY_FAILED row on every developer startup — caught by daemon:watcher-liveness,
  // which counts audit rows, and a good demonstration of why that test exists.
  {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'znxr-gate-src-'))
    const r = checkGate(dir)
    c.ok(r.applicable === false, 'a source checkout (no VERSION, no manifest) is not applicable')
    c.ok(r.ok, 'and is not reported as a failure')
    c.ok(r.reason === null, 'and sets no reason')
    fs.rmSync(dir, { recursive: true, force: true })
  }

  // VERSION present but the manifest gone IS a damaged install, and must stay a failure.
  {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'znxr-gate-dmg-'))
    fs.writeFileSync(path.join(dir, 'VERSION'), '0.2.2')
    const r = checkGate(dir)
    c.ok(r.applicable === true, 'an installed bundle missing its manifest is applicable')
    c.ok(!r.ok, 'and is reported as damaged')
    fs.rmSync(dir, { recursive: true, force: true })
  }

  return c
}
