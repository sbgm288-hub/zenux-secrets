// Synthetic, non-functional credentials for the recorded product demo (#409).
//
// ─────────────────────────────────────────────────────────────────────────────
//  THESE ARE NOT CREDENTIALS. THEY CANNOT AUTHENTICATE TO ANYTHING.
// ─────────────────────────────────────────────────────────────────────────────
//
// Each value is derived, right here at call time, by HMAC-SHA-512 over a fixed public seed
// with a fixed public key — both written in plain sight below. That derivation is the whole
// safety argument, and it is stronger than "we promise it is fake":
//
//   * It is reproducible by anyone. A reader can recompute the exact bytes from this file and
//     confirm the value came out of a hash of two English strings, not out of a provider.
//   * No provider ever issued it, so no provider will ever accept it. An API key is a database
//     row at the provider; a locally hashed string is not in that table and no amount of
//     structural realism puts it there.
//   * It is stable. The same seed produces the same value on every machine and every run. The
//     vault's token is a deterministic HMAC under `vault.key`, which is per-machine — so the
//     ZNXR_ token differs between machines but never changes on yours. That is what makes the
//     demo rehearsable: the token you saw yesterday is the token you get today.
//
// WHY IT STILL LOOKS REAL: the demo has to exercise the REAL detector. A placeholder that
// fails `validate()` — `sk-ant-api03-xxxxxxxx…`, a repeated-character body, a doc example —
// gets rejected by lib/patterns.ts on purpose (#146), so it would prove nothing. These match
// the real prefix, the real character set and the real length, because that is exactly what
// the shipped regex is looking for.
//
// SOURCE-SAFETY: assembled from fragments and a hash, so this file never holds a contiguous
// credential shape on disk. Same convention as lib/patterns.ts's SAFETY NOTE and test/_util.ts
// — a repo-wide secret scanner (and Zenux's own PostToolUse hook) should not light up every
// time someone opens it.
//
// DO NOT paste a real provider credential anywhere near this file, and do not "improve" these
// by copying the shape of a key you actually hold.

import { createHmac } from 'crypto'

/** Public, non-secret. Written out so the derivation can be reproduced by hand. */
const SEED_KEY = 'zenux.synthetic-credential-fixture'

/**
 * Deterministic base64url body of `length` characters. base64url's alphabet
 * ([A-Za-z0-9_-]) is a subset of what every provider prefix in lib/patterns.ts accepts, so
 * the derived body is structurally indistinguishable from a real one to the detector.
 */
function body(label: string, length: number): string {
  let out = ''
  for (let round = 0; out.length < length; round++) {
    out += createHmac('sha512', SEED_KEY).update(`${label}#${round}`).digest('base64url')
  }
  return out.slice(0, length)
}

export interface SyntheticCredential {
  /** Stable id used by the demo scripts and tests. */
  id: string
  /** The display name the shipped detector gives it — what the audit row and dashboard show. */
  type: string
  /** The host lib/patterns.ts binds this credential class to. */
  boundHost: string
  /** Build the value. Never stored in a module constant, so nothing caches a credential shape. */
  value: () => string
}

export const SYNTHETIC: Record<string, SyntheticCredential> = {
  // The demo credential. `sk-ant-api03-` + 95 body characters = 108 total, which is the shape
  // and length of a real Anthropic key — so the detector sees exactly what it sees in the wild.
  anthropic: {
    id: 'anthropic',
    type: 'Anthropic API Key',
    boundHost: 'api.anthropic.com',
    value: () => ['s', 'k', '-', 'ant', '-', 'api', '03', '-'].join('') + body('anthropic.api_key.v1', 95),
  },
  // A second shape, for testing that the demo path is not accidentally Anthropic-specific.
  openai: {
    id: 'openai',
    type: 'OpenAI API Key',
    boundHost: 'api.openai.com',
    value: () => ['s', 'k', '-', 'proj', '-'].join('') + body('openai.api_key.v1', 95),
  },
}

/** The one the recording uses. */
export const DEMO_CREDENTIAL = SYNTHETIC.anthropic

/**
 * The prompt the recording pastes into Claude Code.
 *
 * Deliberately an ordinary developer request. It says nothing about Zenux, contains no
 * placeholder-looking key name, and would be a completely normal thing to type — because a
 * demo of an interception boundary is only worth anything if the thing being intercepted is
 * what people actually do.
 */
export function demoPrompt(): string {
  return [
    'Set up this project to use Anthropic.',
    '',
    `ANTHROPIC_API_KEY=${DEMO_CREDENTIAL.value()}`,
    '',
    'Create the .env file and configure the project to use it.',
  ].join('\n')
}

if (require.main === module) {
  // `--prompt` prints the message to paste; bare prints only non-secret metadata, so an
  // accidental run in a shared terminal does not put a credential-shaped string on screen.
  if (process.argv.includes('--prompt')) {
    process.stdout.write(demoPrompt() + '\n')
  } else {
    for (const c of Object.values(SYNTHETIC)) {
      const v = c.value()
      console.log(`${c.id.padEnd(10)} ${c.type.padEnd(20)} ${v.length} chars  bound to ${c.boundHost}`)
    }
  }
}
