// AES-256-GCM secret vault. Node `crypto` only — no native deps, no network.
//
// Invariants (from daemon/README.md):
//  - the vault key and decrypted secrets never leave the machine, never logged;
//  - the same secret always maps to the same token (deterministic);
//  - list()/audit never expose the plaintext secret — only token + metadata.
//
// Storage dir is overridable via ZENUX_DIR so tests run isolated from ~/.zenux.

import { createCipheriv, createDecipheriv, randomBytes, createHmac } from 'crypto'
import * as fs from 'fs'
import * as path from 'path'
import * as os from 'os'
import { append, newEvent } from './audit'
// #245: the mask is imported, never reimplemented — a second copy of the redaction rule is
// how a UI ends up showing more than the rule says it does. patterns.ts imports nothing from
// here, so there is no cycle.
import { maskSecret } from './patterns'

const DIR = process.env.ZENUX_DIR || path.join(os.homedir(), '.zenux')
const KEY_FILE = path.join(DIR, 'vault.key')
const DB_FILE = path.join(DIR, 'vault.db')
const LOCK_FILE = path.join(DIR, 'vault.db.lock')
const LOCK_STALE_MS = 5000   // a lock file older than this is assumed abandoned by a dead process
const LOCK_TIMEOUT_MS = 5000 // give up waiting and proceed unlocked rather than hang the caller forever
const LOCK_RETRY_MS = 20

// mkdirSync's `mode` only applies on creation — it's a no-op if the dir already exists,
// so an older install left group-writable (0775) stays that way forever. chmodSync forces
// it back to 0700 on every call, closing the same-group create/rename/unlink surface (#123).
function ensureDir() {
  fs.mkdirSync(DIR, { recursive: true, mode: 0o700 })
  fs.chmodSync(DIR, 0o700)
}

function sleepSync(ms: number) {
  Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms)
}

// Advisory cross-process lock via O_EXCL create (atomic on POSIX + Windows). Guards the
// load-modify-save critical section against concurrent hook/proxy/daemon processes racing on
// vault.db (#116). The Go hook takes the SAME lock file, so the two runtimes serialize against
// each other, not merely within themselves — which is the case that actually happens, since
// the Go PreToolUse hook and the Node post-hook/proxy all write this file.
//
// Best-effort by design: a timed-out wait proceeds UNLOCKED rather than hanging the caller.
// The caller is a Claude Code hook in the user's critical path, and blocking it forever is a
// worse failure than a rare lost update. That is a deliberate trade, not an oversight.
function acquireLock(): () => void {
  ensureDir()
  const start = Date.now()
  for (;;) {
    try {
      fs.closeSync(fs.openSync(LOCK_FILE, 'wx'))
      return () => { try { fs.unlinkSync(LOCK_FILE) } catch { /* already gone */ } }
    } catch (err: any) {
      if (err.code !== 'EEXIST') throw err
      try {
        if (Date.now() - fs.statSync(LOCK_FILE).mtimeMs > LOCK_STALE_MS) {
          try { fs.unlinkSync(LOCK_FILE) } catch { /* raced another releaser */ }
          continue
        }
      } catch { continue /* lock vanished between open() and stat() — retry immediately */ }
      if (Date.now() - start > LOCK_TIMEOUT_MS) return () => {}
      sleepSync(LOCK_RETRY_MS)
    }
  }
}

function withLock<T>(fn: () => T): T {
  const release = acquireLock()
  try { return fn() } finally { release() }
}

// O_EXCL closes the create-time TOCTOU (#116): two processes racing the "no key file yet"
// check can no longer both generate and write a DIFFERENT key, silently orphaning every token
// already issued under whichever key loses the race.
// #308: a MISSING key over a POPULATED vault is credential loss, not a fresh install.
// Creating a replacement here is silent and irreversible — the existing entries were sealed
// under the old key, so every ZNXR_ token already written into the user's files would point at
// ciphertext that can never be opened again, while `zenux verify` kept printing PASS because
// its own freshly-minted canary round-trips perfectly under the new key.
//
// Refusing is recoverable; minting is not. Same asymmetry #209 established for an unreadable
// vault.db, applied to the key.
//
// This check is advisory and does NOT reopen #116's create-time race: the O_EXCL create below
// is still what decides the winner between two racing processes, and on a genuinely fresh
// install (no vault.db) `dbHasEntries()` is false, so that path is untouched.
// Exported for the daemon's status surface (#411): "the key has not been created yet" and
// "the key is gone while entries remain" are opposite conditions, and /api/status collapsed
// both into a single `vault: false`. See the comment on baseStatus() in znxr-daemon.ts.
export function dbHasEntries(): boolean {
  let raw: string
  try { raw = fs.readFileSync(DB_FILE, 'utf8') } catch { return false }
  try {
    const db = JSON.parse(raw)
    return !!db && typeof db === 'object' && !Array.isArray(db) && Object.keys(db).length > 0
  } catch {
    // Unparseable is damage, not emptiness — but that is load()'s call to make, via
    // VaultUnreadableError. Do not also refuse the key here or the two errors race to report.
    return false
  }
}

export class VaultKeyMissingError extends Error {
  constructor() {
    super(
      'vault.key is missing but vault.db still holds entries. Zenux will not create a ' +
      'replacement key: the existing entries were sealed under the old one, so a new key would ' +
      'leave every ZNXR_ token already in your files permanently unresolvable. Restore ' +
      'vault.key from a backup, or move vault.db aside to start a new vault.',
    )
    this.name = 'VaultKeyMissingError'
  }
}

function loadKey(): Buffer {
  ensureDir()
  if (!fs.existsSync(KEY_FILE) && dbHasEntries()) throw new VaultKeyMissingError()
  try {
    const k = randomBytes(32)
    const fd = fs.openSync(KEY_FILE, 'wx', 0o600)
    try { fs.writeSync(fd, k.toString('hex')); fs.fsyncSync(fd) } finally { fs.closeSync(fd) }
    return k
  } catch (err: any) {
    if (err.code !== 'EEXIST') throw err
  }
  return Buffer.from(fs.readFileSync(KEY_FILE, 'utf8').trim(), 'hex')
}

// Lazily so a missing HOME / permissions issue fails at use, not import.
let _key: Buffer | null = null
function key(): Buffer { return (_key ||= loadKey()) }

export interface VaultEntry {
  token: string
  type: string
  enc: string                 // ivHex:tagHex:cipherHex
  allowedHost: string | null
  // AAD version (#115). 1 => `enc` was sealed with aadFor(token, type, allowedHost) bound
  // into the GCM tag, so editing any of those three fields makes decryption fail. Absent =>
  // a pre-#115 entry sealed with no AAD; it still decrypts, unauthenticated, so a vault
  // written before this change keeps resolving instead of every ZNXR_ in the user's files
  // going dead on upgrade.
  aad?: 1
  created: string
  lastUsed: string | null
  useCount: number
  // Non-leaking evidence captured at interception (see lib/patterns.maskSecret).
  // Optional so older entries and the proxy's TOFU path stay valid.
  preview?: string            // masked value, e.g. sk-ant-api03••••MY00
  secretLength?: number       // full length of the original secret
  caughtVia?: string          // tool that carried it (Bash | Write | …)
  field?: string              // input field it was found in (command | content | …)
  project?: string            // cwd basename where it was caught
}

export type PublicToken = Omit<VaultEntry, 'enc'>

// Additional Authenticated Data for an entry (#115).
//
// Host binding is the guarantee that makes tokenization protect rather than observe: a token
// that leaks is inert because the proxy only resolves it at its bound host. That check reads
// `allowedHost` — which lived in plain JSON next to the ciphertext, outside the GCM tag. The
// threat model is an agent running AS the user, so it can open vault.db and edit that field.
// Demonstrated: one plain-JSON edit turned a REFUSED_HOST_MISMATCH into delivery of the real
// secret to an attacker-chosen host, with the ciphertext untouched.
//
// Binding token/type/allowedHost as AAD means GCM authenticates them: any edit makes
// decryption fail, so the proxy withholds instead of resolving. `type` is included for the
// same reason — znxr-proxy refuses to resolve anything whose type starts with 'Private Key'
// (#68), and that guard was equally editable.
//
// LENGTH-PREFIXED, not JSON: Go and Node must produce byte-identical AAD or a token written
// by the Go hook will not decrypt in the Node proxy. JSON gives no such guarantee (key order,
// escaping, whitespace). `len:value` concatenation is unambiguous and trivially identical in
// both languages — Buffer.byteLength and Go's len() are both UTF-8 byte counts.
//
// A null allowedHost maps to a single SPACE. It must be a space and not a NUL: this file
// and hook-go/vault.go both build this string, and a raw NUL byte in source is invisible
// in editors and in `git show` (git marks the file binary and prints no textual diff), so
// the Go side was written against a space while this side used a NUL -- every token with
// no inferable host was sealed by the Go hook and unopenable by the Node proxy (#215).
// The space cannot collide with a real binding because bindHost() rejects a blank host.
function aadFor(token: string, type: string, allowedHost: string | null): Buffer {
  const parts = ['ZNXRv1', token, type, allowedHost ?? ' ']
  return Buffer.from(parts.map(p => `${Buffer.byteLength(p, 'utf8')}:${p}`).join(''), 'utf8')
}

function encrypt(plain: string, aad: Buffer): string {
  const iv = randomBytes(12)
  const c = createCipheriv('aes-256-gcm', key(), iv)
  c.setAAD(aad)
  const ct = Buffer.concat([c.update(plain, 'utf8'), c.final()])
  return [iv.toString('hex'), c.getAuthTag().toString('hex'), ct.toString('hex')].join(':')
}

const GCM_TAG_BYTES = 16
function decodeGcmTag(tagHex: unknown): Buffer {
  // Buffer.from(hex) is permissive: invalid or odd-length input can be partially decoded.
  // The on-disk format always emits a 128-bit tag, so accept exactly that format and no
  // attacker-selected shorter authentication strength (#274).
  if (typeof tagHex !== 'string' || !/^[0-9a-f]{32}$/i.test(tagHex)) {
    throw new Error('invalid AES-GCM authentication tag')
  }
  return Buffer.from(tagHex, 'hex')
}

// Throws on a tampered entry — GCM's tag check is what turns a metadata edit into a refusal.
// Callers that must not break the user's work catch it; see resolve().
function decrypt(enc: string, aad: Buffer | null): string {
  const [ivh, tagh, cth] = enc.split(':')
  const d = createDecipheriv('aes-256-gcm', key(), Buffer.from(ivh, 'hex'),
    { authTagLength: GCM_TAG_BYTES })
  if (aad) d.setAAD(aad)
  d.setAuthTag(decodeGcmTag(tagh))
  return Buffer.concat([d.update(Buffer.from(cth, 'hex')), d.final()]).toString('utf8')
}

// Decrypt an entry, applying AAD only if it was sealed with it. A pre-#115 entry has no
// `aad` field and is decrypted unauthenticated — the alternative is that upgrading Zenux
// makes every token already written into the user's files permanently unresolvable.
function decryptEntry(e: VaultEntry): string {
  return decrypt(e.enc, e.aad === 1 ? aadFor(e.token, e.type, e.allowedHost) : null)
}

// Deterministic, non-reversible token derived from the secret under the vault key.
function tokenFor(secret: string): string {
  return 'ZNXR_' + createHmac('sha256', key()).update(secret).digest('hex').slice(0, 24)
}

// Thrown when vault.db EXISTS but cannot be read or parsed. Distinct from "no vault yet",
// which is a legitimate empty state on a fresh install (#209).
// #304 convergence: ported verbatim from the shipped 0.2.4 tree, where this has been running on
// every customer install since it shipped — and where it exists in no commit, which is the whole
// of #304. Landing it here reduces the shipped/main divergence and lets a future release come
// from a reviewed tree without losing behaviour customers already depend on.
//
// Tested against synthetic legacy vaults before porting: 14/14, including the case it exists for
// — an entry whose ciphertext was swapped to hold a DIFFERENT secret's plaintext is refused,
// left byte-identical, counted as skipped, and logged. Refusing is recoverable; laundering a
// tampered entry into authenticated form is not.
export class VaultIntegrityError extends Error {
  constructor(message = 'vault entry failed integrity verification') {
    super(message)
    this.name = 'VaultIntegrityError'
  }
}
export class VaultUnreadableError extends Error {
  constructor(public readonly cause: string, public readonly preserved: string | null) {
    super(
      `~/.zenux/vault.db exists but could not be read (${cause}). Zenux will not issue or ` +
      `resolve tokens against a vault it cannot see, because doing so would mint tokens whose ` +
      `plaintext is stored nowhere and overwrite credentials that may still be recoverable.` +
      (preserved ? ` The damaged file was copied to ${preserved}.` : ''),
    )
    this.name = 'VaultUnreadableError'
  }
}

// Copy the damaged vault aside ONCE before anything else touches it, so a user with a
// partially readable file still has something to bring to support. Best-effort by design:
// if preserving fails we still refuse to proceed — never the other way round.
function preserveDamaged(): string | null {
  const dest = `${DB_FILE}.corrupt.${Date.now()}`
  try {
    if (fs.readdirSync(DIR).some(f => f.startsWith(path.basename(DB_FILE) + '.corrupt.'))) {
      // one sidecar is a rescue; one per call is a disk-filling loop on a hot path
      return null
    }
    fs.copyFileSync(DB_FILE, dest)
    fs.chmodSync(dest, 0o600)
    return dest
  } catch { return null }
}

// #209: a bare `catch { return {} }` here collapsed permissions errors, truncation and
// corrupt JSON into "the vault is empty" — the exact state save()'s comment below forbids.
// Because issue() is load -> mutate -> save, the next tokenization then wrote a one-entry
// vault over the damaged file, atomically and durably, killing every ZNXR_ token already
// in the user's files. A missing file is still legitimately empty; anything else is damage.
function load(): Record<string, VaultEntry> {
  ensureDir()
  if (!fs.existsSync(DB_FILE)) return {}
  let raw: string
  try {
    raw = fs.readFileSync(DB_FILE, 'utf8')
  } catch (e) {
    throw new VaultUnreadableError((e as NodeJS.ErrnoException)?.code || 'read failed', null)
  }
  if (raw.trim() === '') throw new VaultUnreadableError('the file is empty', preserveDamaged())
  let parsed: unknown
  try {
    parsed = JSON.parse(raw)
  } catch {
    throw new VaultUnreadableError('the contents are not valid JSON', preserveDamaged())
  }
  if (parsed === null || typeof parsed !== 'object' || Array.isArray(parsed)) {
    throw new VaultUnreadableError('the contents are not a vault object', preserveDamaged())
  }
  return parsed as Record<string, VaultEntry>
}

// Temp file + fsync + rename: rename is atomic on the same filesystem, so a reader never
// observes a partial write, and a crash/full-disk mid-write leaves the prior vault.db intact
// instead of a truncated one (#116). That matters more here than in most stores: ZNXR_ tokens
// are already written into the user's real files, so a truncated vault is a silent,
// irreversible credential lockout, not a cache miss.
function save(db: Record<string, VaultEntry>) {
  ensureDir()
  const tmp = `${DB_FILE}.tmp.${process.pid}.${randomBytes(4).toString('hex')}`
  const fd = fs.openSync(tmp, 'w', 0o600)
  try {
    fs.writeSync(fd, JSON.stringify(db, null, 2))
    fs.fsyncSync(fd)
  } finally {
    fs.closeSync(fd)
  }
  fs.renameSync(tmp, DB_FILE)
}

export interface IssueEvidence {
  preview?: string
  secretLength?: number
  caughtVia?: string
  field?: string
  project?: string
}

// Issue (or reuse) a token for a secret. Same secret -> same token.
//
// Re-issue UPGRADES a weaker entry rather than discarding the better one (#195). It used to
// be first-write-wins, and because the token is a deterministic HMAC of the secret, the first
// entry was that secret's entry FOREVER, across every future session. Ordering favoured the
// weak path: a secret usually appears in tool OUTPUT (`cat .env`, an API response) before it
// appears in tool INPUT, and the PostToolUse path had neither a host nor evidence — so the
// common case left a permanently unbound, permanently blank token.
//
// Two kinds of upgrade, and they are not symmetric:
//   - evidence (preview/secretLength/caughtVia/field/project) sits OUTSIDE the AAD, so a
//     missing field is simply filled in.
//   - allowedHost is INSIDE the AAD (#115), so it cannot be assigned — the entry has to be
//     re-sealed, and it is verified FIRST. Re-sealing without verifying would launder a
//     tampered entry: an attacker edits allowedHost in vault.db (breaking the tag), triggers
//     a re-sighting, and issue() rewrites their edit into a valid entry. Same posture as
//     bindHost(): on a failed decrypt, leave the entry EXACTLY as found and record it.
//
// Never re-points a non-null host, and never changes `type`. Type is in the AAD and gates the
// proxy's never-resolve rule for private keys (#68), so a later, weaker classification must
// not be able to widen it. Known gap: a private key first seen in output keeps that first
// type forever.
// The whole load-modify-save runs under the lock (#116). The #195 upgrade path makes that
// stricter than it looks: it READS an entry, decrypts it, and writes back a re-sealed
// ciphertext, so an interleaved writer between the read and the write would strand the entry
// against metadata that no longer matches. Read and write must be in the same critical section.
export function issue(secret: string, type: string, allowedHost: string | null = null, ev: IssueEvidence = {}): string {
  return withLock(() => {
    const db = load()
    const token = tokenFor(secret)
    const e = db[token]
    if (!e) {
      db[token] = {
        token, type, enc: encrypt(secret, aadFor(token, type, allowedHost)), allowedHost, aad: 1,
        created: new Date().toISOString(), lastUsed: null, useCount: 0,
        preview: ev.preview, secretLength: ev.secretLength,
        caughtVia: ev.caughtVia, field: ev.field, project: ev.project,
      }
      save(db)
      return token
    }

    let changed = false

    if (!e.allowedHost && allowedHost) {
      let plain: string
      try {
        plain = decryptEntry(e)              // verify under the entry's CURRENT metadata
      } catch {
        try {
          append(newEvent({ event: 'VAULT_TAMPERED', tool: 'vault', token,
            meta: 'entry failed authentication on re-issue — not upgraded, left as found' }))
        } catch { /* never let an audit failure change vault behaviour */ }
        return token
      }
      e.enc = encrypt(plain, aadFor(e.token, e.type, allowedHost))
      e.allowedHost = allowedHost
      e.aad = 1
      changed = true
    }

    for (const k of ['preview', 'secretLength', 'caughtVia', 'field', 'project'] as const) {
      if (e[k] == null && ev[k] != null) { (e as unknown as Record<string, unknown>)[k] = ev[k]; changed = true }
    }

    if (changed) save(db)
    return token
  })
}

// Rotate the secret behind an EXISTING token in place. The token is unchanged — so every
// ZNXR_ already written into the user's files keeps working — but it now resolves to the
// new plaintext. This is the real operation behind the dashboard's "Rotate key": the user
// rotated the credential at the provider and wants the vault to follow. Returns false when
// the token isn't in the vault. Never logs the plaintext; only the encrypted blob + the
// (non-reversible) preview change.
export function rotate(token: string, newPlaintext: string, ev: IssueEvidence = {}): boolean {
  return withLock(() => {
    const db = load()
    const e = db[token]
    if (!e) return false
    // Re-seal under this entry's CURRENT identity, and upgrade a legacy entry to AAD while
    // we are rewriting its ciphertext anyway — rotation is the one operation that already
    // replaces `enc`, so it costs nothing and shrinks the unauthenticated population.
    //
    // The AAD is derived from the entry read INSIDE this lock. That is load-bearing now that
    // issue() can also change allowedHost (#195): without the lock, a host upgrade landing
    // between this read and this write would leave `enc` sealed against stale metadata and
    // the token permanently unresolvable.
    e.enc = encrypt(newPlaintext, aadFor(e.token, e.type, e.allowedHost))
    e.aad = 1
    e.secretLength = newPlaintext.length
    if (ev.preview !== undefined) e.preview = ev.preview
    save(db)
    return true
  })
}

// Resolve a token back to its secret. Used by the egress proxy ONLY — never
// exposed over the dashboard API.
//
// Returns null on a tampered entry rather than throwing (#115). The caller is the proxy,
// mid-request: a throw there would surface as a 502 with no explanation, while null leaves
// the inert token on the wire — the same fail-safe path as a host mismatch. The tamper is
// recorded so it is not a silent refusal (#109).
export function resolve(token: string): string | null {
  return withLock(() => {
    const db = load()
    const e = db[token]
    if (!e) return null
    let secret: string
    try {
      secret = decryptEntry(e)
    } catch {
      try {
        append(newEvent({ event: 'VAULT_TAMPERED', tool: 'vault', token,
          meta: 'entry failed authentication — token/type/allowedHost was modified after issue' }))
      } catch { /* never block egress on an audit failure */ }
      return null
    }
    // Only count a use that actually produced a secret.
    e.lastUsed = new Date().toISOString()
    e.useCount++
    save(db)
    return secret
  })
}

// Public view for the dashboard: tokens + metadata, never the plaintext secret.
export function list(): PublicToken[] {
  return Object.values(load()).map(({ enc, ...rest }) => rest)
}

// Metadata for a single token (no plaintext). Used by the proxy to enforce
// host-binding before it ever decrypts a secret.
export function meta(token: string): PublicToken | null {
  const e = load()[token]
  if (!e) return null
  const { enc, ...rest } = e
  return rest
}

// Sets allowedHost only when it was previously null; never silently re-points a binding.
// The proxy does not call this for a host-less token (#452, #95). Those tokens are refused
// at egress and stay unbound.
//
// #115: allowedHost is inside the GCM tag, so it cannot simply be assigned — the entry has
// to be RE-SEALED under the new AAD or it would never decrypt again. Decrypt with the old
// AAD (allowedHost null), re-encrypt with the new one. If the decrypt fails the entry was
// already tampered with; leave it exactly as found and record it, rather than re-sealing an
// attacker's edit into a valid entry.
//
// A blank host is refused (#215). The AAD represents "not yet bound" as a single space, so a
// token bound to " " — or to "" — would build the same AAD as an unbound one, and a tampered
// entry could be made to authenticate by blanking the field. The check belongs here, at the writer.
export function bindHost(token: string, host: string): void {
  if (!host || !host.trim()) return
  withLock(() => {
    const db = load()
    const e = db[token]
    if (!e || e.allowedHost) return
    if (e.aad === 1) {
      let secret: string
      try {
        secret = decryptEntry(e)
      } catch {
        try {
          append(newEvent({ event: 'VAULT_TAMPERED', tool: 'vault', token,
            meta: 'entry failed authentication during TOFU bind — not re-sealed' }))
        } catch { /* best effort */ }
        return
      }
      e.allowedHost = host
      e.enc = encrypt(secret, aadFor(e.token, e.type, host))
    } else {
      // Pre-#115 entry: nothing authenticates the metadata, so a plain assignment is all
      // that is possible. Upgrading it here would need the plaintext, which is exactly what
      // we can still read — so take the opportunity.
      try {
        const secret = decryptEntry(e)
        e.allowedHost = host
        e.enc = encrypt(secret, aadFor(e.token, e.type, host))
        e.aad = 1
      } catch {
        e.allowedHost = host
      }
    }
    save(db)
  })
}

export function size(): number {
  return Object.keys(load()).length
}

// ── #245: rewrite previews left in the pre-#53 format ────────────────────────
//
// The preview is the masked value the dashboard shows next to a token. Before #53 it kept
// the first TWELVE characters plus the last four; it now keeps four and four, and fully
// redacts anything shorter than 16 chars. Entries written before that change still carry the
// old shape — `AKIAH9TB68KE••••9RNU` is twelve of an AWS key's twenty characters sitting in a
// UI whose whole promise is that it never shows you the secret.
//
// Rewriting is safe because the preview is derived, not stored data: the plaintext is right
// there in the vault, so the correct mask can simply be recomputed. Only entries whose
// preview does not already match the current shape are touched, so this is idempotent and a
// no-op on any vault written after #53.
//
// An entry that cannot be decrypted (tampered, or sealed against metadata that has since
// changed — #115) is SKIPPED, never cleared. A stale preview over-reveals; an empty one on an
// entry we could not read would destroy the only human-readable handle on a credential the
// user may still need to find.
const CURRENT_PREVIEW_SHAPE = /^(.{4}•{8}.{4}|•{8})$/

// Upgrade pre-#115 entries to authenticated metadata (AAD), refusing any that fail integrity.
//
// A legacy entry was sealed with NO AAD, so `allowedHost` and `type` sat in plain JSON beside
// the ciphertext where a process at the agent's UID could edit them. Re-sealing under
// aadFor(token, type, allowedHost) binds those fields into the GCM tag. The verification before
// re-sealing is the security-critical half: without `tokenFor(plaintext) === dbToken` an
// attacker could swap ciphertext between records and have the migration bless the result.
//
// Skipped entries are left EXACTLY as found and reported, never repaired or dropped — the same
// asymmetry as #209. Runs under the vault lock; idempotent (entries with aad === 1 are not even
// scanned), so a second run is a no-op.
export function migrateLegacyAad(): { scanned: number; migrated: number; skipped: number } {
  return withLock(() => {
    const db = load()
    let scanned = 0, migrated = 0, skipped = 0
    for (const [dbToken, e] of Object.entries(db)) {
      if (e.aad === 1) continue
      scanned++
      try {
        const plaintext = decryptEntry(e)
        if (e.token !== dbToken || tokenFor(plaintext) !== dbToken) throw new VaultIntegrityError()
        e.enc = encrypt(plaintext, aadFor(e.token, e.type, e.allowedHost))
        e.aad = 1
        migrated++
      } catch {
        skipped++
        try {
          append(newEvent({ event: 'VAULT_TAMPERED', tool: 'vault', token: dbToken,
            meta: 'legacy entry failed startup migration — left as found' }))
        } catch { /* best effort */ }
      }
    }
    if (migrated > 0) save(db)
    return { scanned, migrated, skipped }
  })
}

export function migrateStalePreviews(): { scanned: number; rewritten: number; skipped: number } {
  return withLock(() => {
    const db = load()
    let scanned = 0, rewritten = 0, skipped = 0
    for (const e of Object.values(db)) {
      if (!e.preview || CURRENT_PREVIEW_SHAPE.test(e.preview)) continue
      scanned++
      let plaintext: string
      try { plaintext = decryptEntry(e) } catch { skipped++; continue }
      if (!plaintext) { skipped++; continue }
      e.preview = maskSecret(plaintext)
      if (e.secretLength === undefined) e.secretLength = plaintext.length
      rewritten++
    }
    if (rewritten > 0) save(db)
    return { scanned, rewritten, skipped }
  })
}
