// #114: the vault master key must not sit in plaintext next to the ciphertext it protects.
//
// Zenux's threat model is an AI agent running as the user. Such an agent can `cat
// ~/.zenux/vault.key` — which made AES-256-GCM on vault.db decorative against the one
// attacker the product exists to stop. An OS keychain does not fix this either: the same
// agent, running as the same user, can ask the keychain. And on this class of machine
// (headless Linux, WSL, containers, Kali) there is frequently no keychain at all.
//
// So the key is sealed under a passphrase the user knows and nothing on disk knows, and is
// only ever unsealed into the daemon's memory. The hook and the CLI never hold it. The
// egress proxy runs in-process with the daemon (znxr-daemon imports znxr-proxy), so it uses
// the in-memory key directly and the daemon never needs to expose a "give me the secret"
// endpoint at all. There is no resolve API to attack — only issue.
//
// scrypt is used rather than PBKDF2 because it is memory-hard, and it ships in Node's stdlib
// (no dependency added to a security-critical path). Parameters below are the interactive
// profile: ~64 MB, a few hundred ms on a laptop — deliberate, since this runs once per
// unlock, not per tool call.

import { randomBytes, scryptSync, createCipheriv, createDecipheriv, timingSafeEqual } from 'crypto'
import * as fs from 'fs'
import * as os from 'os'
import * as path from 'path'

const DIR = process.env.ZENUX_DIR || path.join(os.homedir(), '.zenux')
const SEALED = path.join(DIR, 'vault.key.enc')
const LEGACY = path.join(DIR, 'vault.key')

// N must be a power of two. 2^15 with r=8 => 32768 * 8 * 128 = 32 MiB per hash; maxmem has
// to be raised above Node's 32 MiB default or scryptSync throws.
const KDF = { N: 1 << 15, r: 8, p: 1, keylen: 32, maxmem: 96 * 1024 * 1024 }

export interface SealedKey {
  v: 1
  kdf: 'scrypt'
  N: number; r: number; p: number
  salt: string; iv: string; tag: string; ct: string
}

export class WrongPassphrase extends Error {
  constructor() { super('wrong passphrase'); this.name = 'WrongPassphrase' }
}

export function sealedPath(): string { return SEALED }
export function legacyPath(): string { return LEGACY }
export function isSealed(): boolean { return fs.existsSync(SEALED) }
export function hasLegacyPlaintextKey(): boolean { return fs.existsSync(LEGACY) }

function kek(passphrase: string, salt: Buffer, p: { N: number; r: number; p: number }): Buffer {
  return scryptSync(passphrase.normalize('NFKC'), salt, KDF.keylen, { ...p, maxmem: KDF.maxmem })
}

// Encrypt `masterKey` under `passphrase` and write it atomically. Atomic because a torn
// write here loses every secret in the vault — same rationale as #116, applied to the one
// file whose corruption is unrecoverable.
export function seal(masterKey: Buffer, passphrase: string): void {
  if (masterKey.length !== 32) throw new Error(`master key must be 32 bytes, got ${masterKey.length}`)
  if (!passphrase) throw new Error('passphrase must not be empty')
  const salt = randomBytes(16)
  const iv = randomBytes(12)
  const c = createCipheriv('aes-256-gcm', kek(passphrase, salt, KDF), iv)
  const ct = Buffer.concat([c.update(masterKey), c.final()])
  const blob: SealedKey = {
    v: 1, kdf: 'scrypt', N: KDF.N, r: KDF.r, p: KDF.p,
    salt: salt.toString('hex'), iv: iv.toString('hex'),
    tag: c.getAuthTag().toString('hex'), ct: ct.toString('hex'),
  }
  fs.mkdirSync(DIR, { recursive: true, mode: 0o700 })
  const tmp = SEALED + '.tmp'
  fs.writeFileSync(tmp, JSON.stringify(blob), { mode: 0o600 })
  fs.renameSync(tmp, SEALED)
}

const GCM_TAG_BYTES = 16
function decodeGcmTag(tagHex: unknown): Buffer {
  // Buffer.from(hex) silently accepts partial input. Sealed keys are always written with a
  // 128-bit tag, so a shorter stored value is corruption, not a selectable GCM profile.
  if (typeof tagHex !== 'string' || !/^[0-9a-f]{32}$/i.test(tagHex)) {
    throw new Error('invalid AES-GCM authentication tag')
  }
  return Buffer.from(tagHex, 'hex')
}

// Recover the master key. GCM's auth tag is what distinguishes a wrong passphrase from a
// corrupt file: a wrong KEK fails authentication, so there is no oracle beyond "no".
export function unseal(passphrase: string): Buffer {
  const blob: SealedKey = JSON.parse(fs.readFileSync(SEALED, 'utf8'))
  if (blob.v !== 1 || blob.kdf !== 'scrypt') throw new Error(`unsupported sealed-key format v=${blob.v} kdf=${blob.kdf}`)
  const d = createDecipheriv('aes-256-gcm', kek(passphrase, Buffer.from(blob.salt, 'hex'), blob),
    Buffer.from(blob.iv, 'hex'), { authTagLength: GCM_TAG_BYTES })
  d.setAuthTag(decodeGcmTag(blob.tag))
  try {
    return Buffer.concat([d.update(Buffer.from(blob.ct, 'hex')), d.final()])
  } catch {
    throw new WrongPassphrase()
  }
}

// One-way migration from the pre-#114 plaintext key.
//
// Deliberately does NOT delete the plaintext file. Losing the master key makes every ZNXR_
// token already written into the user's real files permanently unresolvable, so the delete
// is a separate, explicit step the caller takes only after proving an unseal round-trip
// against the actual vault. See `dropLegacyPlaintextKey`.
export function migrateLegacyKey(passphrase: string): { migrated: boolean; reason?: string } {
  if (isSealed()) return { migrated: false, reason: 'already sealed' }
  if (!hasLegacyPlaintextKey()) return { migrated: false, reason: 'no legacy key to migrate' }
  const raw = fs.readFileSync(LEGACY, 'utf8').trim()
  const masterKey = Buffer.from(raw, 'hex')
  if (masterKey.length !== 32) return { migrated: false, reason: `legacy key is ${masterKey.length} bytes, expected 32` }
  seal(masterKey, passphrase)
  const roundTripped = unseal(passphrase)
  if (roundTripped.length !== masterKey.length || !timingSafeEqual(roundTripped, masterKey)) {
    fs.unlinkSync(SEALED)
    return { migrated: false, reason: 'round-trip verification failed — sealed file removed, plaintext key untouched' }
  }
  return { migrated: true }
}

// Removes the plaintext key. Refuses unless a sealed key exists AND unseals to exactly the
// same bytes — never leave the user with no way back to their own secrets.
export function dropLegacyPlaintextKey(passphrase: string): { dropped: boolean; reason?: string } {
  if (!hasLegacyPlaintextKey()) return { dropped: false, reason: 'no plaintext key present' }
  if (!isSealed()) return { dropped: false, reason: 'refusing: no sealed key exists' }
  const legacy = Buffer.from(fs.readFileSync(LEGACY, 'utf8').trim(), 'hex')
  // A wrong passphrase is a refusal, not an exception. Every other rejection here returns
  // { dropped: false, reason }, so letting WrongPassphrase escape means a caller that only
  // checks `.dropped` crashes on the one input a user is most likely to get wrong — and this
  // is the call that deletes the only recoverable copy of the master key.
  let sealed: Buffer
  try {
    sealed = unseal(passphrase)
  } catch (e) {
    if (e instanceof WrongPassphrase) return { dropped: false, reason: 'refusing: wrong passphrase' }
    throw e
  }
  if (legacy.length !== sealed.length || !timingSafeEqual(legacy, sealed)) {
    return { dropped: false, reason: 'refusing: sealed key does not match the plaintext key' }
  }
  fs.unlinkSync(LEGACY)
  return { dropped: true }
}
