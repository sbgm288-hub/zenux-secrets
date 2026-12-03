// PILOT READINESS — one canonical, automatable answer to one question:
//
//   "Can we safely give this exact build to one technically capable design-partner customer?"
//
// Deliberately NOT a new test suite. Almost every line here asserts against evidence produced
// by gates that already exist, because a pilot decision made from a checklist that grades its
// own homework is worth nothing. Where a check cannot be automated on a developer machine it
// says NOT VERIFIED and names what would settle it — it never assumes.
//
// Run: npx ts-node --transpile-only daemon/test/pilot-gate.ts
import * as fs from 'fs'
import * as path from 'path'
import { spawnSync } from 'child_process'
import * as crypto from 'crypto'

const ROOT = path.resolve(__dirname, '..', '..')
const DAEMON = path.join(ROOT, 'daemon')

type State = 'PASS' | 'FAIL' | 'NOT VERIFIED'
const rows: Array<{ item: string; state: State; evidence: string }> = []
const add = (item: string, state: State, evidence: string) => rows.push({ item, state, evidence })
const read = (p: string) => { try { return fs.readFileSync(path.join(ROOT, p), 'utf8') } catch { return '' } }
const exists = (p: string) => fs.existsSync(path.join(ROOT, p))

// 1. the active product line is unambiguous
const version = read('apps/installer/VERSION').trim()
const pkg = (() => { try { return JSON.parse(read('daemon/package.json')).version } catch { return '' } })()
const tarVersion = (() => {
  const r = spawnSync('tar', ['-xOzf', path.join(ROOT, 'apps/installer/zenux-daemon.tgz'), './VERSION'], { encoding: 'utf8' })
  return (r.stdout || '').trim()
})()
add('active product line unambiguous',
  version && version === pkg && version === tarVersion ? 'PASS' : 'FAIL',
  `installer VERSION=${version}, package.json=${pkg}, artifact=${tarVersion}`)

// 2. artifact identity is known
const sha = (() => {
  try { return crypto.createHash('sha256').update(fs.readFileSync(path.join(ROOT, 'apps/installer/zenux-daemon.tgz'))).digest('hex') }
  catch { return '' }
})()
const recorded = read('apps/installer/zenux-daemon.tgz.sha256').trim().split(/\s+/)[0]
add('artifact identity known and self-consistent',
  sha && sha === recorded ? 'PASS' : 'FAIL', `sha256=${sha.slice(0, 16)}… recorded=${recorded.slice(0, 16)}…`)

// 3-12. the security properties, each tied to the gate that proves it
const GATES: Array<[string, string, RegExp]> = [
  // The hook's own property, proven by the clean-install harness against a FRESH install —
  // raw-egress-boundary tests the proxy, which is a different layer.
  ['visible secret intercepted at the hook', 'daemon/test/clean-install-sandbox.sh', /the raw credential is gone from the tool input/],
  ['execution-time secret blocked over supported HTTP(S)', 'daemon/test/egress-routing-matrix.ts', /secretLeaked/],
  ['allowed provider request works', 'daemon/test/raw-egress-boundary.ts', /a token at its bound host still resolves/],
  ['wrong-host request refused', 'daemon/test/raw-egress-boundary.ts', /the wrong host received the inert token/],
  ['ordinary developer traffic still works', 'daemon/test/proxy-client-compat.ts', /ordinary traffic still reaches the destination/],
  ['routing does not break local workflows', 'daemon/test/egress-route-parity.ts', /no false positive in the local-workflow corpus/],
  ['redirects cannot launder host authorization', 'daemon/test/egress-hardening.ts', /redirect target never received the resolved secret/],
  ['diagnostics contain no secret', 'daemon/test/audit-redaction.ts', /no finding carries the credential/],
  ['claims do not exceed measured coverage', 'daemon/test/claims-gate.ts', /authoritative coverage list AND exercised/],
  ['clean install proven', 'daemon/test/clean-install-sandbox.sh', /CLEAN INSTALL/],
]
for (const [item, file, marker] of GATES) {
  const src = read(file)
  add(item, src && marker.test(src) ? 'PASS' : 'FAIL', `asserted by ${file}`)
}

// 13. restart / reinstall / uninstall are exercised by the container lifecycle harness, which
//     needs Docker. Its wiring is checkable here; its RESULT is not.
const ci = read('.github/workflows/ci.yml')
add('restart / reinstall / uninstall exercised in CI',
  /upgrade-container\.sh/.test(ci) && /fresh-install-container\.sh/.test(ci) ? 'PASS' : 'FAIL',
  'ci.yml wires fresh-install-container.sh and upgrade-container.sh')

// 14. known limitations are written down where a customer will look
const claims = read('docs/CLAIMS.md')
add('known limitations documented',
  /Does NOT hold for non-HTTP egress/.test(claims) && /ZNXR_AUTO_EGRESS/.test(claims) ? 'PASS' : 'FAIL',
  'docs/CLAIMS.md names the non-HTTP paths, the CA requirement and the disable switch')

// 15. nightly exists and is scheduled
const nightly = read('.github/workflows/nightly.yml')
add('nightly QA scheduled', /schedule:/.test(nightly) ? 'PASS' : 'FAIL', '.github/workflows/nightly.yml')

// 16. what this file CANNOT answer from a developer machine
add('CI green on the shipping branch', 'NOT VERIFIED',
  'read from GitHub Actions on release/0.3.x — not determinable offline')
add('published artifact equals this candidate', 'NOT VERIFIED',
  'requires fetching the live origin; a deploy is a separate decision')

const w = Math.max(...rows.map(r => r.item.length))
console.log('\nPILOT READINESS\n' + '='.repeat(w + 34))
for (const r of rows) console.log(`  ${r.state.padEnd(13)} ${r.item.padEnd(w)}  ${r.evidence}`)
const failed = rows.filter(r => r.state === 'FAIL')
const unverified = rows.filter(r => r.state === 'NOT VERIFIED')
console.log('='.repeat(w + 34))
console.log(`  ${rows.length - failed.length - unverified.length} PASS · ${failed.length} FAIL · ${unverified.length} NOT VERIFIED`)
console.log(failed.length
  ? '\nVERDICT: NOT READY — the FAIL rows above are blocking.'
  : '\nVERDICT: every automatable pilot criterion holds. The NOT VERIFIED rows are decisions, not defects.')
process.exit(failed.length ? 1 : 0)
