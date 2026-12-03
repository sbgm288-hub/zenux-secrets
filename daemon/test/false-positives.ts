// False-positive tranche. Runs the REAL findSecrets over a real codebase (the daemon's
// own node_modules — lots of minified JS, hashes, base64) and counts spurious ZNXR_
// matches per detector. A gate that tokenizes innocent strings gets uninstalled, so the
// loose OpenAI regex sk-(?:proj-)?[0-9A-Za-z_-]{20,} is the prime suspect.
import * as fs from 'fs'
import * as path from 'path'
import { findSecrets } from '../lib/patterns'
import { Checker, j, rnd } from './_util'

// Tunable gate: max spurious matches tolerated over the scanned sample.
const THRESHOLD = Number(process.env.ZNXR_FP_THRESHOLD ?? 0)
const MAX_FILES = 3000
const EXT = new Set(['.js', '.ts', '.json', '.md', '.map'])

function* walk(dir: string): Generator<string> {
  let ents: fs.Dirent[]
  try { ents = fs.readdirSync(dir, { withFileTypes: true }) } catch { return }
  for (const e of ents) {
    const p = path.join(dir, e.name)
    if (e.isDirectory()) yield* walk(p)
    else if (EXT.has(path.extname(e.name))) yield p
  }
}

export function run(): Checker {
  const c = new Checker()
  const root = path.resolve(__dirname, '../node_modules')
  if (!fs.existsSync(root)) { c.info('node_modules not found — FP scan skipped'); return c }

  const byType: Record<string, number> = {}
  let files = 0, total = 0
  for (const f of walk(root)) {
    if (files >= MAX_FILES) break
    let txt = ''
    try { const st = fs.statSync(f); if (st.size > 1_000_000) continue; txt = fs.readFileSync(f, 'utf8') } catch { continue }
    files++
    for (const m of findSecrets(txt)) { byType[m.type] = (byType[m.type] || 0) + 1; total++ }
  }

  c.info(`scanned ${files} files in node_modules; ${total} spurious match(es)`)
  for (const [t, n] of Object.entries(byType).sort((a, b) => b[1] - a[1])) c.info(`  ${t}: ${n}`)
  c.ok(total <= THRESHOLD, `false-positive count ${total} within threshold ${THRESHOLD}`)
  if (total > 0) c.info('note: tighten the offending detector(s); the OpenAI sk- prefix is the usual culprit')

  // #137 — self-trip guard: the gate must not tokenize its OWN source/docs. These files
  // deliberately contain credential *shapes* and ZNXR_ example tokens (e.g. `ZNXR_xxx` in a
  // connection-string comment). A single match here means the hook would corrupt the repo's
  // documentation on read — and, by the same rule, a user's docs. Must stay exactly 0.
  const selfSrc = [
    path.resolve(__dirname, '../lib/patterns.ts'),
    path.resolve(__dirname, '../hook-go/detect.go'),
    path.resolve(__dirname, '../../README.md'),
    path.resolve(__dirname, '../../SECURITY.md'),
  ]
  let selfHits = 0
  for (const f of selfSrc) {
    let txt = ''
    try { txt = fs.readFileSync(f, 'utf8') } catch { continue }
    const ms = findSecrets(txt)
    if (ms.length) { selfHits += ms.length; c.info(`  SELF-TRIP in ${path.basename(f)}: ${ms.map(m => `${m.type}=${JSON.stringify(m.value)}`).join(', ')}`) }
  }
  c.ok(selfHits === 0, `gate does not tokenize its own source/docs (self-trip count ${selfHits}) (#137)`)

  // #141: sk_test_ is a Stripe test-mode key — routinely committed to public test fixtures
  // on purpose (low leak value) — and Zenux rewrites in place, so tokenizing one corrupts
  // the fixture. Reproduces the exact real-world FP from an empirical eval over a 753-file
  // real-OSS sample (stripe-node/test/telemetry.spec.ts). Only sk_live_ should be caught.
  const stripeTestKey = j('s', 'k', '_test_', 'FEiILxKZwnmmocJD')
  const stripeTestHits = findSecrets(stripeTestKey)
  c.ok(stripeTestHits.length === 0, `Stripe test-mode key (sk_test_) is not tokenized — fixture-safe (#141)`)
  const stripeLiveKey = j('s', 'k', '_live_', 'FEiILxKZwnmmocJDaaaaaaaa')
  const stripeLiveHits = findSecrets(stripeLiveKey)
  c.ok(stripeLiveHits.length === 1 && stripeLiveHits[0].type === 'Stripe Secret Key', `Stripe live key (sk_live_) still caught after the sk_test_ fix (#141)`)

  // #146 — canonical doc-example / placeholder credentials must NOT be tokenized: they're not
  // secrets, and Zenux rewrites in place, so tokenizing one corrupts a README/tutorial file
  // (same failure class as #40). Live dogfood found two: the canonical AWS docs example
  // access key, and a Stripe live-key placeholder padded with repeated `x`s.
  const docExamples = [
    { label: 'AWS docs example access key',              text: j('A', 'K', 'IA', 'IOSFODNN7EXAMPLE') },
    { label: 'Stripe live-key placeholder (repeated x)', text: j('s', 'k', '_live_', 'x'.repeat(24)) },
    { label: 'Stripe live-key placeholder (repeated X)', text: j('s', 'k', '_live_', 'X'.repeat(24)) },
    { label: 'GitHub PAT containing the word "example"', text: j('gh', 'p_', 'example', rnd(29)) },
  ]
  let docExampleHits = 0
  for (const { label, text } of docExamples) {
    const ms = findSecrets(text)
    if (ms.length) docExampleHits += ms.length
    c.ok(ms.length === 0, `doc-example placeholder not tokenized: ${label}`)
  }

  // Regression guard: the doc-example gate must stay narrow — a REAL secret of the same
  // detector shape (high-entropy body, no known-example match) must still be caught.
  const realLookalikes = [
    { label: 'AWS access key (real-shaped, random tail)', text: j('A', 'K', 'IA', rnd(16).toUpperCase().replace(/[^A-Z0-9]/g, 'A')) },
    { label: 'Stripe live key (real-shaped, random tail)', text: j('s', 'k', '_live_', rnd(24)) },
  ]
  let missedRealSecrets = 0
  for (const { label, text } of realLookalikes) {
    const ms = findSecrets(text)
    if (ms.length !== 1) missedRealSecrets++
    c.ok(ms.length === 1, `real look-alike secret still caught: ${label}`)
  }
  c.info(`doc-example FP corpus: ${docExampleHits} spurious hit(s), ${missedRealSecrets} missed real-shaped secret(s) (#146)`)

  // The letters `sk-` inside an ordinary word must not read as an OpenAI key. Found in the
  // wild: ws 8.23's README links to Node's docs with the anchor `...mask-output-offset-length`,
  // which matched sk-(?:proj-)?[0-9A-Za-z_-]{20,}. A real key body always holds digits.
  const anchorText = 'see https://nodejs.org/api/http.html#httpwebsocketmasksource-mask-output-offset-length'
  c.ok(findSecrets(anchorText).length === 0, 'a URL anchor containing "mask-output-..." is not an OpenAI key')
  const wordy = j('s', 'k', '-', 'this-is-just-a-long-hyphenated-phrase')
  c.ok(findSecrets(`label: ${wordy}`).length === 0, 'a digit-free sk- phrase is not an OpenAI key')
  const realish = j('s', 'k', '-', 'proj-', rnd(40), '7')
  c.ok(findSecrets(`OPENAI_API_KEY=${realish}`).length === 1, 'a real-shaped OpenAI key (with digits) is still caught')

  return c
}
