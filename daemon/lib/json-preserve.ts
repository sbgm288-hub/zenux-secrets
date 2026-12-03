// Round-trip a tool_input through JSON without corrupting number literals (#210).
//
// The hook parses tool_input, walks every string, and re-serializes. JSON.parse turns every
// number into a double, so any literal a double cannot hold exactly comes back changed:
//
//   12345678901234567890  ->  12345678901234567000
//   9007199254740993      ->  9007199254740992
//
// and Claude Code then runs the tool with the changed value. The worst failure class this
// product has: no error, no audit row, a wrong result. A snowflake ID, a database bigint, a
// transaction amount in minor units, a nanosecond timestamp — all silently off, and only when
// Zenux happened to tokenize a secret in the same call, which makes it look unrelated.
//
// The fix cannot be "parse into a bigint type": the value has to survive JSON.stringify at the
// other end, and there is no number type that both parses and serializes losslessly here. So
// the literals never become numbers at all. Before parsing, every lossy number literal is
// swapped for a unique string sentinel; after serializing, the sentinel is swapped back for
// the original characters. The walk in between sees a string it has no reason to touch.
//
// Only LOSSY literals are substituted. Ordinary numbers keep their normal path, so the
// sentinel machinery is inert on essentially every real payload and cannot regress it.
import { randomBytes } from 'crypto'

// Per-process nonce so a sentinel can never collide with content the user actually sent. A
// fixed marker would be a (remote, but free to remove) way to smuggle a literal into a string.
const NONCE = randomBytes(8).toString('hex')
const mark = (i: number) => `__ZNXRNUM_${NONCE}_${i}__`

// JSON number grammar: -?int(frac)?(exp)?  — RFC 8259.
const NUMBER_RE = /-?(?:0|[1-9]\d*)(?:\.\d+)?(?:[eE][+-]?\d+)?/y

/**
 * True when JSON.parse -> JSON.stringify would not give back these exact characters.
 *
 * The comparison is against the literal as written, so `1.0` and `1e2` are treated as lossy
 * even though their VALUE survives — their spelling does not, and a tool that string-matches
 * its own input is entitled to get back what it sent. Preserving them costs nothing.
 */
function isLossy(literal: string): boolean {
  const n = Number(literal)
  if (!Number.isFinite(n)) return true
  return String(n) !== literal
}

export interface Preserved<T> {
  value: T
  /** Put the original literals back into a JSON string produced from `value`. */
  restore(serialized: string): string
}

/**
 * JSON.parse, with every lossy number literal held aside as an exact string.
 *
 * Throws exactly what JSON.parse throws on invalid input — callers already treat that as
 * "allow the call unchanged", and this must not turn a parse error into a different one.
 */
export function parsePreservingNumbers<T = any>(text: string): Preserved<T> {
  const literals: string[] = []
  let out = ''
  let i = 0
  const n = text.length

  while (i < n) {
    const ch = text[i]

    // Strings are copied verbatim, escapes included. Scanning them properly is the whole
    // reason this is a scanner and not a regex: a number-shaped run inside a string value
    // (a version, an ID in prose, a JSON document nested as text) must never be substituted.
    if (ch === '"') {
      const start = i++
      while (i < n) {
        if (text[i] === '\\') { i += 2; continue }
        if (text[i] === '"') { i++; break }
        i++
      }
      out += text.slice(start, i)
      continue
    }

    // A number literal can only START where a value can start, and in well-formed JSON that
    // means the previous non-whitespace character is one of these. Without that guard the
    // digits inside a key like "a1" would already be handled (keys are strings, above), but
    // this also rules out anything the scanner has not accounted for.
    if (ch === '-' || (ch >= '0' && ch <= '9')) {
      NUMBER_RE.lastIndex = i
      const m = NUMBER_RE.exec(text)
      if (m && m.index === i) {
        const lit = m[0]
        if (isLossy(lit)) {
          out += JSON.stringify(mark(literals.length))
          literals.push(lit)
        } else {
          out += lit
        }
        i += lit.length
        continue
      }
    }

    out += ch
    i++
  }

  const value = JSON.parse(out) as T

  return {
    value,
    restore(serialized: string): string {
      if (literals.length === 0) return serialized
      let r = serialized
      for (let k = 0; k < literals.length; k++) {
        // The sentinel is a whole string value, so it is replaced together with its quotes —
        // turning it back into a bare number literal. Every sentinel is unique, so a single
        // pass per index is enough and there is nothing to escape in the pattern.
        r = r.split(JSON.stringify(mark(k))).join(literals[k])
      }
      return r
    },
  }
}
