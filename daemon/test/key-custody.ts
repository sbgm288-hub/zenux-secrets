// Key custody — the invariant behind #114 / #282.
//
//   A process running at the AGENT's UID cannot decrypt any vault entry.
//
// This does not hold today, and that is the point of the file. Measured 2026-08-14 against
// the live install: 914 of 914 entries decrypted by ~20 lines of Node reading `vault.key` and
// `vault.db` directly — no daemon, no proxy, no hook. Every other control the product has
// (AAD binding, host-binding, the `Private Key` never-resolve rule, the peer-UID checks, the
// TTY gates on rotate and restore) sits on a path the attacker never has to walk.
//
// Reported as a SOFT finding, deliberately. Making it hard today would turn the whole suite
// red and block unrelated work on a gap that is already tracked, understood and scheduled —
// the repo's existing convention for a known-open bypass (see the runner's header). It flips
// to a pass BY ITSELF the moment the fix lands, because the probe below is written against
// what is actually on disk rather than against a version flag: once there is no plaintext key
// for the agent's UID to read, `recovered` is null and the GAP line becomes an ok line.
//
// DEFINITION OF DONE for #282: this tranche reports zero gaps, and the `note()` on the
// custody probe is promoted to `ok()` so a regression fails the build.
//
// The attacker's decrypt is reimplemented here rather than imported. That is not duplication
// to be refactored away: `aadFor` is module-private in lib/vault.ts, and an attacker with the
// key file would reconstruct it exactly this way. Reimplementing it also means the test fails
// if the on-disk AAD format silently changes — which is precisely the cross-runtime drift
// that caused #215.

import { createDecipheriv } from 'crypto'
import * as fs from 'fs'
import * as os from 'os'
import * as path from 'path'
import { Checker, rnd } from './_util'

const DIR = process.env.ZENUX_DIR || path.join(os.homedir(), '.zenux')
const KEY_FILE = path.join(DIR, 'vault.key')
const SEALED_FILE = path.join(DIR, 'vault.key.enc')
const DB_FILE = path.join(DIR, 'vault.db')

// Byte-identical to lib/vault.ts aadFor / hook-go vault.go. Length-prefixed, and a null host
// is a single SPACE — not a NUL. See the #215 note in lib/vault.ts before touching this.
function aadFor(token: string, type: string, allowedHost: string | null): Buffer {
  const parts = ['ZNXRv1', token, type, allowedHost ?? ' ']
  return Buffer.from(parts.map(p => `${Buffer.byteLength(p, 'utf8')}:${p}`).join(''), 'utf8')
}

/**
 * Everything a process at the agent's UID can do with nothing but read access to ~/.zenux.
 * Returns the recovered plaintext, or null when the key is not readable as this user.
 */
function attackerRecover(token: string): string | null {
  let keyHex: string
  try {
    keyHex = fs.readFileSync(KEY_FILE, 'utf8').trim()
  } catch {
    return null // no plaintext key readable as this UID — the invariant is holding
  }
  const key = Buffer.from(keyHex, 'hex')
  if (key.length !== 32) return null

  let db: Record<string, { enc: string; type: string; allowedHost: string | null; aad?: 1 }>
  try {
    db = JSON.parse(fs.readFileSync(DB_FILE, 'utf8'))
  } catch {
    return null
  }
  const e = db[token]
  if (!e) return null

  try {
    const [ivh, tagh, cth] = e.enc.split(':')
    const d = createDecipheriv('aes-256-gcm', key, Buffer.from(ivh, 'hex'))
    if (e.aad === 1) d.setAAD(aadFor(token, e.type, e.allowedHost))
    d.setAuthTag(Buffer.from(tagh, 'hex'))
    return Buffer.concat([d.update(Buffer.from(cth, 'hex')), d.final()]).toString('utf8')
  } catch {
    return null
  }
}

export function run(): Checker {
  const c = new Checker()
  // eslint-disable-next-line @typescript-eslint/no-var-requires
  const vault = require('../lib/vault') as typeof import('../lib/vault')

  // Assembled at call time so this source file never holds a contiguous credential shape.
  const secret = 'sk-ant-api03-' + rnd(40)
  const token = vault.issue(secret, 'Anthropic API Key', 'api.anthropic.com', {
    preview: 'sk-a••••••••cust', secretLength: secret.length, caughtVia: 'test', field: 'command',
  })

  // ── Properties that hold today and must keep holding ──────────────────────
  c.ok(token.startsWith('ZNXR_'), 'issue() returns a ZNXR_ token')
  c.ok(!token.includes(secret), 'the token does not contain the secret')

  const dbBytes = fs.readFileSync(DB_FILE, 'utf8')
  c.ok(!dbBytes.includes(secret), 'vault.db holds no plaintext copy of the secret')

  const auditPath = path.join(DIR, 'audit.jsonl')
  if (fs.existsSync(auditPath)) {
    c.ok(!fs.readFileSync(auditPath, 'utf8').includes(secret), 'audit.jsonl holds no plaintext copy')
  }

  // Permissions are necessary but nowhere near sufficient — they stop ANOTHER user, and the
  // threat model's attacker is THIS user. Asserted anyway so a regression to 0644 is caught.
  if (fs.existsSync(KEY_FILE)) {
    c.ok((fs.statSync(KEY_FILE).mode & 0o777) === 0o600, 'vault.key is mode 0600')
  }
  c.ok((fs.statSync(DIR).mode & 0o777) === 0o700, 'the Zenux directory is mode 0700')

  // ── The invariant itself ──────────────────────────────────────────────────
  const recovered = attackerRecover(token)
  const sealed = fs.existsSync(SEALED_FILE)
  const plaintextKeyPresent = fs.existsSync(KEY_FILE)

  c.note(
    recovered === secret,
    'a process at the agent\'s UID recovered the plaintext from vault.key + vault.db ' +
    '(#114/#282 — host-binding, AAD and the TTY gates are all bypassed by this path)',
  )
  c.note(
    plaintextKeyPresent,
    `the master key is on disk in plaintext at ${path.basename(KEY_FILE)}`,
  )

  if (recovered !== null && recovered !== secret) {
    // Neither "attacker won" nor "attacker lost" — the AAD format or the record shape moved
    // under us. Hard-fail, because a silently-changed on-disk format is #215 all over again.
    c.ok(false, 'attacker decrypt returned something other than the secret — on-disk format drift')
  }

  c.info(sealed
    ? 'vault.key.enc is present — sealed key custody is wired'
    : 'vault.key.enc absent — lib/keyring.ts is implemented but not wired into lib/vault.ts')
  c.info('done when: this tranche reports 0 gaps and the custody note is promoted to ok()')

  return c
}
