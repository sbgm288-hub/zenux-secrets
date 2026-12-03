// #132 — Conformance report generator.
//
// Emits a buyer-runnable, claim-by-claim proof: for every guarantee stated in SECURITY.md
// it prints WHAT is promised, HOW it's proven and at WHICH sink (the real endpoint — file
// bytes, wire bytes, vault — never the audit log), and the LIVE pass/fail from the real
// `guarantees` tranche (no mocks). This is the connective tissue between the security page
// and the test suite that a security-engineer buyer re-runs on a machine they pick.
//
//   Run:  cd daemon && npx ts-node --transpile-only test/conformance.ts        # -> stdout
//         cd daemon && npx ts-node --transpile-only test/conformance.ts report.md
//
// Exit code is 0 only when every claim with an automated check passed, so this doubles as a
// gate. Reinforcing standalone proofs (boundary-wire, proxy-loopback, …) are named per claim
// but run separately via test/run.ts — this generator scores the in-process `guarantees`
// tranche, which is the portable, daemon-free core.

import * as fs from 'fs'
import * as os from 'os'
import * as path from 'path'

// Isolate the vault BEFORE requiring any lib that reads ZENUX_DIR at import time.
if (!process.env.ZENUX_DIR) process.env.ZENUX_DIR = fs.mkdtempSync(path.join(os.tmpdir(), 'znxr-conformance-'))

// eslint-disable-next-line @typescript-eslint/no-var-requires
const { run } = require('./guarantees')

// The claim catalog. `id` matches the G-tag the guarantees tranche prints, so results are
// correlated by parsing that tranche's output — the report can never drift from the code.
// `sink` names WHERE the property is verified; `reinforced` names the wire/OS-level standalone
// proofs that back the in-process check.
interface Claim { id: string; promise: string; sink: string; reinforced: string }
const CATALOG: Claim[] = [
  { id: 'G1',  promise: 'A recognized secret in tool input never reaches the sink in the clear — it is tokenized before the tool runs.', sink: "the tool's updatedInput / file bytes", reinforced: 'hook-paths, legacy:validate-hook (real hook binary → updatedInput bytes)' },
  { id: 'G2',  promise: 'The same secret always maps to the same token (deterministic).', sink: 'vault', reinforced: '—' },
  { id: 'G3',  promise: 'A token is non-reversible without the key; resolve round-trips the exact secret and the token leaks no substring of it.', sink: 'vault', reinforced: 'egress:proxy-loopback, egress:launch-e2e (round-trip at the wire)' },
  { id: 'G4',  promise: 'Host is captured at interception: a provider key binds to its canonical API, not to an attacker-controllable co-located URL.', sink: 'wire bytes at destination', reinforced: 'egress:boundary-wire, hook-paths #93 (binding at the wire / in the vault)' },
  { id: 'G5',  promise: 'The exfil guard records an allowedHost and binding is trust-on-first-use — never silently re-pointed.', sink: 'vault + wire bytes', reinforced: 'egress:boundary-wire, egress:proxy-loopback (refused at a foreign host)' },
  { id: 'G6',  promise: 'Private keys never resolve at egress, at any host — a key in an outbound request is treated as exfil.', sink: 'wire bytes at destination', reinforced: 'egress:proxy-loopback #68 (withheld even at the bound host)' },
  { id: 'G7',  promise: 'The masked preview cannot reconstruct a short secret and does not leak its length.', sink: 'dashboard API / audit preview', reinforced: '—' },
  { id: 'G8',  promise: 'The dashboard/audit API holds tokens and a masked preview, never the plaintext secret.', sink: 'dashboard API surface', reinforced: 'daemon-api-guard' },
  { id: 'G9',  promise: 'base64/hex-encoded variants of a secret are still detected and tokenized.', sink: "the tool's updatedInput", reinforced: 'evasion surface' },
  { id: 'G10', promise: "Zenux's own ZNXR_ tokens are never re-detected as secrets (no double-tokenization / file corruption).", sink: 'detector', reinforced: 'false positives' },
  { id: 'G11', promise: 'Fail-safe: if the hook degrades, input passes unchanged — never half-tokenized, never a leaked raw secret.', sink: "the tool's updatedInput", reinforced: 'fail-safe tranche (spawns the hook with the daemon down)' },
  { id: 'G12', promise: 'No telemetry: the at-rest / detection modules make no network egress of their own.', sink: 'source (import guard)', reinforced: 'proxy-hardening (only egress is the agent’s own request)' },
]

interface Result { pass: number; fail: number }

// Run the real guarantees tranche and bucket each PASS/FAIL line under its G-tag.
function score(): { byClaim: Map<string, Result>; totalPass: number; totalFail: number } {
  const c = run() as { lines: string[]; pass: number; fail: number }
  const byClaim = new Map<string, Result>()
  for (const line of c.lines) {
    const m = line.match(/^\s*(PASS|FAIL)\s+(G\d+)\b/)
    if (!m) continue
    const r = byClaim.get(m[2]) ?? { pass: 0, fail: 0 }
    m[1] === 'PASS' ? r.pass++ : r.fail++
    byClaim.set(m[2], r)
  }
  return { byClaim, totalPass: c.pass, totalFail: c.fail }
}

function verdict(r: Result | undefined): string {
  if (!r || (r.pass === 0 && r.fail === 0)) return 'referenced (see reinforcing proof)'
  if (r.fail > 0) return `FAIL (${r.pass}/${r.pass + r.fail})`
  return `PASS (${r.pass}/${r.pass})`
}

function report(): { md: string; ok: boolean } {
  const { byClaim, totalPass, totalFail } = score()
  const now = new Date().toISOString().replace('T', ' ').slice(0, 16) + ' UTC'
  const lines: string[] = []
  lines.push('# Zenux conformance report')
  lines.push('')
  lines.push(`_Generated ${now} by \`daemon/test/conformance.ts\` against the real \`lib\` code in an isolated vault — no mocks._`)
  lines.push('')
  lines.push('Each row is a stated guarantee, the sink (real endpoint) where it is verified, and the')
  lines.push('live result from the in-process `guarantees` tranche. Reinforcing wire/OS-level proofs run')
  lines.push('via `npx ts-node test/run.ts`. **Assertions are on sinks, never on the audit log.**')
  lines.push('')
  lines.push('| Claim | Promise | Verified at (sink) | Result | Reinforced by |')
  lines.push('|-------|---------|--------------------|--------|---------------|')
  let ok = true
  for (const cl of CATALOG) {
    const r = byClaim.get(cl.id)
    const v = verdict(r)
    if (v.startsWith('FAIL')) ok = false
    lines.push(`| **${cl.id}** | ${cl.promise} | ${cl.sink} | ${v} | ${cl.reinforced} |`)
  }
  lines.push('')
  lines.push(`**Suite total (guarantees tranche):** ${totalPass} pass, ${totalFail} fail.`)
  lines.push('')
  lines.push('> Reproduce: `cd daemon && npm install && npx ts-node --transpile-only test/conformance.ts`')
  lines.push('> Full wire/OS proofs: `npx ts-node --transpile-only test/run.ts`')
  return { md: lines.join('\n'), ok: ok && totalFail === 0 }
}

const { md, ok } = report()
const outFile = process.argv[2]
if (outFile) { fs.writeFileSync(outFile, md + '\n'); console.log(`conformance report written to ${outFile}`) }
else { console.log(md) }
process.exit(ok ? 0 : 1)
