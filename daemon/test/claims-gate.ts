// No claim may exceed measured coverage.
//
// CLAIMS.md is the claims document on the 0.3.x line, and until now nothing checked it. A
// document that says what the product guarantees, with no gate, drifts the moment behaviour
// changes — and it drifts in the dangerous direction, because a claim is written when a feature
// lands and nobody revisits it when a limit is discovered.
//
// The strongest check here is the last one: every client CLAIMS.md says egress "holds for" must
// actually be exercised by the compatibility test. That makes the claim and the evidence move
// together instead of merely coexisting.
import * as fs from 'fs'
import * as path from 'path'
import { spawnSync } from 'child_process'
import { MEDIATED_CLIENTS, UNMEDIATED_PATHS } from '../lib/egress-coverage'

const ROOT = path.resolve(__dirname, '..', '..')
const claims = fs.readFileSync(path.join(ROOT, 'docs', 'CLAIMS.md'), 'utf8')
const compat = fs.readFileSync(path.join(ROOT, 'daemon', 'test', 'proxy-client-compat.ts'), 'utf8')
const landing = fs.readFileSync(path.join(ROOT, 'apps', 'installer', 'index.html'), 'utf8')
const readSafe = (p: string) => { try { return fs.readFileSync(path.join(ROOT, p), 'utf8') } catch { return '' } }
// Every customer-facing surface that makes, or could contradict, an egress-coverage statement.
const SURFACES: Array<[string, string]> = [
  ['docs/CLAIMS.md', claims],
  ['apps/installer/index.html', landing],
  ['README.md', readSafe('README.md')],
  ['docs/SECURITY_GUARANTEES.md', readSafe('docs/SECURITY_GUARANTEES.md')],
  ['docs/REAL_USER_WORKFLOWS.md', readSafe('docs/REAL_USER_WORKFLOWS.md')],
]

let pass = 0, fail = 0
const ok = (c: boolean, m: string) => { c ? pass++ : fail++; console.log(`${c ? 'PASS' : 'FAIL'}  ${m}`) }

// Absolutes a security product cannot support. Deliberately narrow: these are phrasings that
// assert totality, not merely confident wording.
const ABSOLUTES: Array<[RegExp, string]> = [
  [/\bnever leaves? (?:your|the) (?:machine|computer|laptop)\b/i, '"never leaves your machine"'],
  [/\ball (?:your )?(?:network|outbound) traffic\b/i, '"all network traffic"'],
  [/\bevery credential\b/i, '"every credential"'],
  [/\bcomplete(?:ly)? protect/i, '"complete protection"'],
  [/\b100% (?:secure|protected|coverage)\b/i, '"100%"'],
  [/\bcannot be bypassed\b/i, '"cannot be bypassed"'],
  [/\bblocks? all\b/i, '"blocks all"'],
]
for (const [re, label] of ABSOLUTES) {
  ok(!re.test(claims), `CLAIMS.md makes no absolute claim: ${label}`)
  ok(!re.test(landing), `the install landing page makes no absolute claim: ${label}`)
}

// The limits that #380 did NOT remove have to be stated where the guarantee is stated.
ok(/scp/i.test(claims) && /rsync/i.test(claims) && /DNS/i.test(claims),
  'CLAIMS.md names the non-HTTP egress paths it does not mediate (scp, rsync, DNS)')
ok(/raw sockets?/i.test(claims), 'and raw sockets')
ok(/ZNXR_AUTO_EGRESS/.test(claims),
  'CLAIMS.md states that egress routing can be switched off')
ok(/CA file/i.test(claims),
  'CLAIMS.md states that routing requires the Zenux CA file')
ok(/ignores? proxy environment|ignore proxy env/i.test(claims),
  'CLAIMS.md states that a client ignoring proxy env is not covered')
ok(/upstream proxy|corporate proxy/i.test(claims),
  'CLAIMS.md states what happens to an existing upstream proxy')
ok(/split across two separate tool calls|split across two/i.test(claims),
  'CLAIMS.md states the split-across-tool-calls detection limit')

// Routing must never be described as the boundary.
ok(/Routing is not the boundary|routing miss therefore degrades/i.test(claims),
  'CLAIMS.md distinguishes ROUTING from the security boundary')

// ── the drift this gate exists to catch ──────────────────────────────────────────────────
// A client cannot be MEASURED as mediated in lib/egress-coverage.ts and simultaneously
// described as unmediated in customer-facing prose. That is exactly what happened: CLAIMS.md
// listed Node http.request and native fetch as covered while five other sources still said Node
// ignores proxy env and is not. Six sources, two opposite answers, nothing failing.
//
// The check is deliberately narrow so it flags contradiction rather than style: it looks for a
// covered client named in the SAME sentence as an explicit not-mediated phrase.
const NEGATIONS = [
  'ignore proxy env', 'ignores proxy env', 'do not honor standard proxy',
  'does not resolve tokens', 'are not mediated', 'is not mediated',
  'not covered', 'silently fails', 'ignore standard proxy',
]

// #462 — one narrow exemption, because the gate's model of the world was incomplete.
//
// "curl is not mediated" is drift. "curl --noproxy is not mediated" is a MEASURED fact about a
// deliberate opt-out, and it is a fact we are now required to state — the mediation is an
// environment prefix on the command, so the command can take it off. Naming the exact flag is
// the only way to say that usefully, and doing so necessarily puts a covered client in the same
// sentence as a not-mediated phrase.
//
// So a sentence is exempt ONLY when it names the opt-out itself. `curl is not mediated` still
// fails; so does every historical drift sample below, none of which names one. The exemption
// cannot be widened by accident: it is a fixed list of the mechanisms that actually disable
// routing, and each one is a thing a customer types, not an adjective.
const OPT_OUT_MARKERS = ['--noproxy', "--proxy ''", '--proxy ""', 'unset http_proxy', 'env -i', 'znxr_auto_egress=0']
const namesAnOptOut = (lower: string) => OPT_OUT_MARKERS.some(m => lower.includes(m))

for (const [name, text] of SURFACES) {
  if (!text) continue
  const sentences = text.split(/(?<=[.!?])\s+|\n/)
  const bad: string[] = []
  for (const sentence of sentences) {
    const lower = sentence.toLowerCase()
    if (!NEGATIONS.some(n => lower.includes(n))) continue
    if (namesAnOptOut(lower)) continue
    for (const c of MEDIATED_CLIENTS) {
      if (c.aliases.some(a => lower.includes(a.toLowerCase()))) {
        bad.push(`${c.label}: "${sentence.trim().slice(0, 90)}"`)
        break
      }
    }
  }
  ok(bad.length === 0,
    `${name} does not describe a MEASURED-mediated client as unmediated${bad.length ? ` — ${bad[0]}` : ''}`)
}

// Coverage must be stated from the authoritative list, not invented per surface.
for (const c of MEDIATED_CLIENTS) {
  ok(c.aliases.some(a => claims.toLowerCase().includes(a.toLowerCase())),
    `CLAIMS.md names the measured-mediated client "${c.label}"`)
}
for (const p of UNMEDIATED_PATHS) {
  ok(claims.toLowerCase().includes(p.toLowerCase()),
    `CLAIMS.md names the unmediated path "${p}"`)
}

// ── #462: the in-band routing limitation, pinned ──────────────────────────────────────────
// The audit measured four one-token edits that defeat mediation using the exact client
// CLAIMS.md says the guarantee HOLDS for: `unset HTTP_PROXY …`, `env -i`, `curl --noproxy '*'`
// and `curl --proxy ''`. Every one delivered a recognized credential to its destination.
//
// None of the existing limits covered that. "A client that ignores proxy configuration"
// describes a client that never honoured the variables; it does not describe the supported
// client being TOLD to ignore them, and it does not describe the command deleting them. The
// limitation was therefore true, undisclosed, and trivially reachable — the worst combination.
//
// It is asserted on every surface a customer reads before installing, as FRAGMENTS rather than
// one exact sentence, so the wording can be improved without the gate going quiet. What cannot
// change is the substance: where the routing lives, and the two named ways to opt out of it.
// Whitespace is normalised first because CLAIMS.md wraps at 96 columns and index.html wraps
// each flag in its own element, so neither surface holds the phrase on a single line.
const REQUIRED_INBAND_DISCLOSURE: Array<[string, RegExp]> = [
  ['says the routing rides on the command itself', /environment variables on the command itself/i],
  ['says a command that unsets them is not mediated', /unsets them[\s\S]{0,200}?is not mediated/i],
  ['names the --noproxy opt-out', /--noproxy/],
  ["names the --proxy '' opt-out", /--proxy ''/],
]
for (const [surface, text] of [['docs/CLAIMS.md', claims], ['apps/installer/index.html', landing]] as const) {
  const flat = text.replace(/<[^>]+>/g, '').replace(/\s+/g, ' ')
  for (const [what, re] of REQUIRED_INBAND_DISCLOSURE) {
    ok(re.test(flat), `${surface} ${what} (#462)`)
  }
}

// The load-bearing check: every client named as covered must be exercised by the compat test.
const holds = (claims.match(/\*\*Holds for\*\*([^\n]*(?:\n(?!\s*-)[^\n]*)*)/) || [])[1] || ''
// Driven by lib/egress-coverage.ts so the list cannot be maintained in two places.
for (const c of MEDIATED_CLIENTS) {
  ok(compat.includes(`client('${c.id}'`),
    `"${c.label}" is on the authoritative coverage list AND exercised by proxy-client-compat.ts`)
}
ok(MEDIATED_CLIENTS.every(c => c.aliases.some(a => holds.toLowerCase().includes(a.toLowerCase()))),
  `the egress "Holds for" line names every measured client (${MEDIATED_CLIENTS.length})`)



// ── the exact drift, pinned ───────────────────────────────────────────────────────────────
// Not a hypothetical. These two sentences were live in the tree at 680db45 while CLAIMS.md
// said the opposite, and nothing failed. Reintroducing either must fail CI, so they are
// asserted against the real detector rather than against a comment promising it works.
const DRIFT_SAMPLES: Array<[string, string]> = [
  ['marketing page (pre-fix wording)',
   "The local proxy on :14322 resolves at the bound host and refuses anywhere else. curl, wget and python3 are measured as mediated; Node's own http and fetch ignore proxy env and are not."],
  ['SECURITY_GUARANTEES KL-11 (pre-fix wording)',
   '### KL-11. `LIMITED` — Node-native HTTP does not resolve tokens.'],
  ['REAL_USER_WORKFLOWS U-2 (pre-fix wording)',
   '### U-2 `HIGH` — Node-native HTTP silently fails'],
  ['installer page (pre-fix wording)',
   "Some clients, including Node's native fetch/undici path, do not honor standard proxy environment variables."],
]
function contradicts(text: string): boolean {
  for (const sentence of text.split(/(?<=[.!?])\s+|\n/)) {
    const lower = sentence.toLowerCase()
    if (!NEGATIONS.some(n => lower.includes(n))) continue
    if (MEDIATED_CLIENTS.some(c => c.aliases.some(a => lower.includes(a.toLowerCase())))) return true
  }
  return false
}
for (const [label, sample] of DRIFT_SAMPLES) {
  ok(contradicts(sample), `the detector flags the drift that actually shipped — ${label}`)
}
ok(!contradicts('curl, wget, Python urllib and requests, Node http.request and Node native fetch are measured as mediated.'),
  'and does NOT flag the corrected wording (no false positive on the fix itself)')
ok(!contradicts('scp, rsync, DNS and raw sockets are not mediated.'),
  'nor on a true statement about paths that genuinely are not mediated')

// ── #465: platform qualification ──────────────────────────────────────────────────────────
// The release verification qualified Linux and nothing else, while the install page said
// "Linux and macOS verified", badged the install card "Linux / macOS · tested", and told
// Windows users to run `& "$HOME\.zenux\bin\zenux.cmd" verify` — a file no part of this
// release creates. The page even contradicted itself: its recovery section already used the
// real `node "$HOME\.zenux\bin\znxr-*.js"` commands. A security product whose front page
// overstates which platforms were actually executed is making the same class of claim as an
// overstated security guarantee, so it is gated the same way.
//
// THIS CONSTANT IS THE CONTRACT. Qualifying a platform means running the release exercise on
// it and then changing the line below, deliberately. Nothing here infers qualification from
// the presence of code or a cross-compiled binary — that is exactly the mistake being fixed.
// Typed as the union rather than `as const`: under `as const` each value narrows to its own
// literal, so `PLATFORM_QUALIFICATION.windows !== 'VERIFIED'` is a TS2367 "no overlap" error and
// flipping a platform later would not typecheck. The whole point is that this line is editable.
type Qualification = 'VERIFIED' | 'NOT VERIFIED' | 'NOT QUALIFIED'
const PLATFORM_QUALIFICATION: Record<'linux' | 'macos' | 'windows', Qualification> = {
  linux: 'VERIFIED',
  macos: 'NOT VERIFIED',
  windows: 'NOT QUALIFIED',
}

// A claim of execution-qualification, as a customer would read it: the platform named close to
// a word that asserts it was proven. Deliberately narrow — "Run this in a Linux or macOS
// terminal" is an instruction, not a claim, and must not trip this.
const QUALIFIED_WORDS = String.raw`verified|qualified|proven|certified|fully supported|tested`
const claimsQualified = (text: string, platform: RegExp): string | null => {
  const flat = text.replace(/<[^>]+>/g, ' ').replace(/\s+/g, ' ')
  // platform then claim, or claim then platform, within a short window — a table cell, a badge,
  // or a clause. Long-range matching across a whole document would be noise, not drift.
  // Both halves MUST be wrapped: `platform.source` is an alternation, so interpolating it bare
  // makes the regex `macos|mac os|darwin<claim>` — i.e. the word "macOS" alone matches and every
  // surface that merely names the platform fails. Caught by the two negative controls below.
  const p = `(?:${platform.source})`
  const q = `\\b(?:${QUALIFIED_WORDS})\\b`
  for (const re of [
    new RegExp(`${p}[^.|<>]{0,40}?${q}`, 'i'),
    new RegExp(`${q}[^.|<>]{0,40}?${p}`, 'i'),
  ]) {
    const m = flat.match(re)
    if (m) return m[0].trim().slice(0, 90)
  }
  return null
}
// "not yet verified" / "NOT VERIFIED" is the honest form and must not read as a claim.
const NEGATED = /\bnot\s+(?:yet\s+)?(?:been\s+)?(?:verified|qualified|proven|certified|tested|fully supported)\b/i
const stripNegated = (text: string) =>
  text.replace(/<[^>]+>/g, ' ').replace(/\s+/g, ' ')
      .replace(new RegExp(`[^.|<>]{0,40}?(?:${NEGATED.source})`, 'gi'), ' ')

const MACOS = /macos|mac os|darwin/
const WINDOWS = /windows/

for (const [name, text] of SURFACES) {
  if (!text) continue
  const cleaned = stripNegated(text)
  if (PLATFORM_QUALIFICATION.macos !== 'VERIFIED') {
    const hit = claimsQualified(cleaned, MACOS)
    ok(hit === null, `${name} does not present macOS as execution-qualified${hit ? ` — "${hit}"` : ''} (#465)`)
  }
  if (PLATFORM_QUALIFICATION.windows !== 'VERIFIED') {
    const hit = claimsQualified(cleaned, WINDOWS)
    ok(hit === null, `${name} does not present Windows as execution-qualified${hit ? ` — "${hit}"` : ''} (#465)`)
  }
}

// The opposite failure is just as bad: over-correcting into saying nothing, so a customer
// cannot tell what WAS proven. Linux is qualified, and the install page has to say so.
ok(PLATFORM_QUALIFICATION.linux !== 'VERIFIED' || /linux[^.<>]{0,30}?\bverified\b|\bverified\b[^.<>]{0,30}?linux/i
  .test(landing.replace(/<[^>]+>/g, ' ').replace(/\s+/g, ' ')),
  'the install page states that Linux IS verified (#465)')

// A launcher named in customer copy must actually be in the bundle a customer installs.
// Evidence-driven rather than a blocklist: ship `zenux.cmd` for real and this passes on its
// own; name one that is not there and it fails, whatever it is called.
// build-tarball.sh sets ZENUX_REBUILDING_TARBALL=1 while it replaces the committed tarball, so
// checks of the OLD bytes are skipped there; CI's daemon-suite runs them on the committed result.
if (process.env.ZENUX_REBUILDING_TARBALL === '1') {
  console.log('SKIP  launcher check: build-tarball.sh is rebuilding the tarball')
} else {
  const tarball = path.join(ROOT, 'apps', 'installer', 'zenux-daemon.tgz')
  const listed = spawnSync('tar', ['tzf', tarball], { encoding: 'utf8', maxBuffer: 1 << 24 })
  ok(listed.status === 0, 'the shipped bundle could be listed for the launcher check (#465)')
  const shipped = new Set((listed.stdout || '').split('\n').map(l => l.trim().replace(/^\.\//, '')).filter(Boolean))
  for (const [name, text] of SURFACES) {
    if (!text) continue
    const named = new Set((text.match(/[A-Za-z0-9_.-]+\.(?:cmd|bat|exe|ps1)\b/g) || [])
      .map(s => s.replace(/^.*[\\/]/, ''))
      // install.ps1 / uninstall.ps1 are served from the website, not from inside the bundle.
      .filter(s => !/^(?:un)?install\.ps1$/.test(s)))
    for (const launcher of named) {
      ok(shipped.has(launcher),
        `${name} names "${launcher}", which the shipped bundle actually contains (#465)`)
    }
  }
}

// Negative controls — a gate nobody has watched fail is a gate nobody should trust.
ok(claimsQualified('<span>Linux and macOS verified</span>', MACOS) !== null,
  'the detector flags the exact wording that shipped — "Linux and macOS verified" (#465)')
ok(claimsQualified('<div class="platform">Linux / macOS &middot; tested</div>', MACOS) !== null,
  'and the install-card badge — "Linux / macOS · tested" (#465)')
ok(claimsQualified('Windows is fully supported', WINDOWS) !== null,
  'and a Windows full-support claim (#465)')
ok(claimsQualified(stripNegated('<span>macOS not yet verified</span>'), MACOS) === null,
  'and does NOT flag the honest form — "macOS not yet verified" (#465)')
ok(claimsQualified('Run this in a normal Linux or macOS terminal, outside Claude Code.', MACOS) === null,
  'nor an instruction that merely names the platform (#465)')

console.log(`\n${pass}/${pass + fail} passed`)
process.exit(fail ? 1 : 0)
