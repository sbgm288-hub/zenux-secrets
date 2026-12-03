// #409 — the recorded demo must exercise the REAL detector with a credential that is
// provably not a credential.
//
// Those two requirements pull against each other, and the failure modes are opposite:
//   * a placeholder obvious enough to be safe (`sk-ant-api03-xxxxxxxx…`) is REJECTED by
//     lib/patterns.ts's validate() on purpose (#146), so the demo would prove nothing;
//   * a value realistic enough to be detected is, by construction, one nobody can eyeball and
//     call fake.
// The fixture resolves this by DERIVING the value from two public strings, so its synthetic
// origin is a fact anyone can recompute rather than a claim in a comment. These tests pin both
// halves: it really is detected, and it really is derived.
import { createHmac } from 'crypto'
import * as fs from 'fs'
import * as path from 'path'
import { Checker } from './_util'

export function run(): Checker {
  const c = new Checker()
  const fixturePath = path.resolve(__dirname, '..', 'demo', 'fixtures', 'synthetic-credentials.ts')
  const { SYNTHETIC, DEMO_CREDENTIAL, demoPrompt } = require('../demo/fixtures/synthetic-credentials') as typeof import('../demo/fixtures/synthetic-credentials')
  const { findSecrets, intendedHost } = require('../lib/patterns') as typeof import('../lib/patterns')

  // ── detected by the shipped detector, at full length ──────────────────────
  for (const cred of Object.values(SYNTHETIC)) {
    const value = cred.value()
    const matches = findSecrets(`ANTHROPIC_API_KEY=${value}`)
    c.ok(matches.length === 1, `${cred.id}: exactly one detector match (got ${matches.length})`)
    if (matches.length !== 1) continue
    const m = matches[0]
    c.ok(m.type === cred.type, `${cred.id}: detected as ${cred.type} (got ${m.type})`)
    c.ok(m.value === value, `${cred.id}: the WHOLE value matched — a partial match would tokenize a prefix and leave the tail on disk`)
    c.ok(intendedHost('', m) === cred.boundHost, `${cred.id}: binds to ${cred.boundHost}`)
  }

  // ── provably synthetic: recompute it here, independently ──────────────────
  // Same derivation, written out a second time from the documentation rather than imported,
  // so this test fails if the fixture ever stops being a hash of two public strings and
  // starts being a value someone pasted in.
  const body = (label: string, n: number) => {
    let out = ''
    for (let round = 0; out.length < n; round++) {
      out += createHmac('sha512', 'zenux.synthetic-credential-fixture').update(`${label}#${round}`).digest('base64url')
    }
    return out.slice(0, n)
  }
  c.ok(
    DEMO_CREDENTIAL.value() === 'sk-' + 'ant-' + 'api03-' + body('anthropic.api_key.v1', 95),
    'the demo credential is exactly HMAC-SHA512(public seed) — recomputed independently here, so it cannot have come from a provider',
  )
  c.ok(DEMO_CREDENTIAL.value() === DEMO_CREDENTIAL.value(), 'deterministic: the same value on every call, so the ZNXR_ token is stable across rehearsals')
  c.ok(DEMO_CREDENTIAL.value().length === 108, 'the same length as a real Anthropic key, so the detector sees the real shape')

  // ── the fixture source itself holds no contiguous credential ──────────────
  // Same convention as lib/patterns.ts's SAFETY NOTE: a file that assembles credentials must
  // not contain one, or every secret scanner in the repo (and Zenux's own PostToolUse hook)
  // lights up on it and people learn to ignore the alarm.
  const source = fs.readFileSync(fixturePath, 'utf8')
  c.ok(findSecrets(source).length === 0, 'the fixture source contains no contiguous credential shape — it is assembled at call time')

  // ── nothing customer-facing publishes a credential shape ──────────────────
  // The marketing page once carried a full-length Anthropic-shaped literal in its demo
  // section: 37 characters, matched by the shipped detector, rendered verbatim on the public
  // page and committed to a public repo. It was synthetic, but nothing on the page or in the
  // source said so, and Zenux's own PostToolUse hook tokenized it every time anyone opened the
  // file — which is a fair signal that it did not belong there. The page now shows the MASKED
  // form the product itself prints, which is safer and more accurate at once.
  for (const rel of [
    ['..', 'apps', 'site', 'lib', 'content.ts'],
    ['..', 'apps', 'dashboard', 'src', 'eventMeta.ts'],
  ]) {
    const file = path.resolve(__dirname, '..', ...rel)
    if (!fs.existsSync(file)) continue
    const found = findSecrets(fs.readFileSync(file, 'utf8'))
    c.ok(found.length === 0, found.length === 0
      ? `${rel.slice(1).join('/')} publishes no credential shape`
      : `${rel.slice(1).join('/')} contains ${found.length} detectable credential shape(s): ${found.map(f => f.type).join(', ')}`)
  }

  // ── the prompt is what a developer would actually type ────────────────────
  const prompt = demoPrompt()
  c.ok(!/DEMO_API_KEY/i.test(prompt), 'the prompt uses ANTHROPIC_API_KEY, not a placeholder name that gives the demo away')
  c.ok(!/zenux/i.test(prompt), 'the prompt never mentions Zenux — the point is that this is an ordinary request')
  c.ok(findSecrets(prompt).length === 1, 'the prompt carries exactly one detectable credential')
  c.ok(prompt.includes('ANTHROPIC_API_KEY='), 'the prompt assigns the key the way a .env line does')

  return c
}

if (require.main === module) {
  const c = run()
  for (const l of c.lines) console.log(l)
  console.log(`\n${c.pass}/${c.pass + c.fail} passed`)
  process.exit(c.fail === 0 ? 0 : 1)
}
