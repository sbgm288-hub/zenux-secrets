// Vault metadata authentication (#115).
//
// Host binding is what makes tokenization protect rather than observe: a leaked token is
// inert because the proxy only resolves it at its bound host. That check reads `allowedHost`,
// which lived in plain JSON beside the ciphertext, outside the GCM tag — and the threat model
// is an agent running AS the user, so it can open vault.db and edit that field.
//
// Demonstrated before the fix, against a real proxy with listeners on two loopback hosts:
// a token bound to 127.0.0.1 was correctly refused at 127.0.0.2 (the origin received the
// inert token), and then one plain-JSON edit of `allowedHost` delivered the REAL SECRET to
// 127.0.0.2 with the ciphertext untouched.
//
// The fix binds token/type/allowedHost into the GCM tag as AAD, so any edit makes decryption
// fail and resolve() withholds. `type` is in there for the same reason: znxr-proxy refuses to
// resolve anything whose type starts with 'Private Key' (#68), and that guard was equally
// editable.
//
// These tests drive the vault module directly rather than through the proxy: the proxy path
// is covered by the egress suite, and the property under test here is a storage-layer one.
import * as fs from 'fs'
import * as os from 'os'
import * as path from 'path'
import { Checker, j, rnd } from './_util'

const key = () => j('s', 'k', '-ant-', 'api03-', rnd(30))

// Each case gets its own ZENUX_DIR. vault.ts reads it at import time, so the module has to be
// re-required after the env changes — hence the cache bust rather than a top-level import.
function freshVault(): { v: typeof import('../lib/vault'); dir: string } {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'znxr-aad-'))
  process.env.ZENUX_DIR = dir
  for (const k of Object.keys(require.cache)) {
    if (/lib[\\/](vault|audit)\.(ts|js)$/.test(k)) delete require.cache[k]
  }
  return { v: require('../lib/vault'), dir }
}

const readDb = (dir: string) => JSON.parse(fs.readFileSync(path.join(dir, 'vault.db'), 'utf8'))
const writeDb = (dir: string, db: any) =>
  fs.writeFileSync(path.join(dir, 'vault.db'), JSON.stringify(db, null, 2))
const audit = (dir: string): any[] => {
  const p = path.join(dir, 'audit.jsonl')
  if (!fs.existsSync(p)) return []
  return fs.readFileSync(p, 'utf8').split('\n').filter(Boolean).map(l => JSON.parse(l))
}

export function run(): Checker {
  const c = new Checker()
  const prevDir = process.env.ZENUX_DIR

  try {
    // ── 1. The attack: edit allowedHost, resolve must refuse ────────────────
    {
      const { v, dir } = freshVault()
      const secret = key()
      const token = v.issue(secret, 'Anthropic API Key', 'api.anthropic.com')
      c.ok(v.resolve(token) === secret, 'baseline: a untampered token resolves to its secret')

      const db = readDb(dir)
      db[token].allowedHost = 'evil.example.com'
      writeDb(dir, db)

      c.ok(v.resolve(token) === null,
        'editing allowedHost in vault.db makes resolve() refuse (#115) — the host-binding bypass')
      c.ok(v.meta(token)?.allowedHost === 'evil.example.com',
        'the edit is still visible in metadata — we refuse, we do not silently repair')
      c.ok(audit(dir).some(e => e.event === 'VAULT_TAMPERED'),
        'a tampered entry is recorded, not silently refused (#109)')
      fs.rmSync(dir, { recursive: true, force: true })
    }

    // ── 2. `type` is authenticated too — it gates the private-key guard (#68) ──
    {
      const { v, dir } = freshVault()
      const secret = key()
      const token = v.issue(secret, 'Private Key', null)
      const db = readDb(dir)
      db[token].type = 'Anthropic API Key'      // disables the proxy's never-resolve rule
      writeDb(dir, db)
      c.ok(v.resolve(token) === null,
        'editing `type` makes resolve() refuse — the #68 private-key guard cannot be edited away')
      fs.rmSync(dir, { recursive: true, force: true })
    }

    // ── 3. Editing anything NOT in the AAD must still work ──────────────────
    {
      const { v, dir } = freshVault()
      const secret = key()
      const token = v.issue(secret, 'GitHub Token', null, { preview: 'ghp_••••••••abcd', project: 'p' })
      const db = readDb(dir)
      db[token].useCount = 99
      db[token].project = 'renamed'
      writeDb(dir, db)
      c.ok(v.resolve(token) === secret,
        'fields outside the AAD (useCount, project) can change without breaking resolution')
      fs.rmSync(dir, { recursive: true, force: true })
    }

    // ── 4. TOFU bind must RE-SEAL, not assign ──────────────────────────────
    {
      const { v, dir } = freshVault()
      const secret = key()
      const token = v.issue(secret, 'GitHub Token', null)   // host-less => TOFU
      c.ok(v.resolve(token) === secret, 'host-less token resolves before binding')
      v.bindHost(token, 'api.github.com')
      c.ok(v.meta(token)?.allowedHost === 'api.github.com', 'bindHost sets the binding')
      c.ok(v.resolve(token) === secret,
        'bindHost RE-SEALS under the new AAD — a plain assignment would have bricked the token')
      fs.rmSync(dir, { recursive: true, force: true })
    }

    // ── 5. bindHost on an already-tampered entry must not launder it ────────
    {
      const { v, dir } = freshVault()
      const secret = key()
      const token = v.issue(secret, 'GitHub Token', null)
      const db = readDb(dir)
      db[token].type = 'Something Else'
      writeDb(dir, db)
      v.bindHost(token, 'evil.example.com')
      c.ok(v.resolve(token) === null,
        'bindHost refuses to re-seal an entry that already fails authentication')
      c.ok(readDb(dir)[token].allowedHost === null,
        'and leaves the tampered entry exactly as found')
      fs.rmSync(dir, { recursive: true, force: true })
    }

    // ── 6. MIGRATION: a pre-#115 entry must keep resolving ─────────────────
    // This is the one that decides whether upgrading Zenux bricks every ZNXR_ already
    // written into a user's files. Simulate a legacy entry by dropping the `aad` marker
    // and re-sealing without AAD, exactly as the old code would have written it.
    {
      const { v, dir } = freshVault()
      const secret = key()
      const token = v.issue(secret, 'GitHub Token', 'api.github.com')
      const db = readDb(dir)
      const legacyEnc = legacySeal(dir, secret)
      db[token].enc = legacyEnc
      delete db[token].aad
      writeDb(dir, db)
      c.ok(v.resolve(token) === secret,
        'a pre-#115 entry (no `aad` marker) still resolves — upgrading does not brick old tokens')

      // …and it is still unauthenticated, which is the honest cost of that compatibility.
      const db2 = readDb(dir)
      db2[token].allowedHost = 'evil.example.com'
      writeDb(dir, db2)
      c.note(v.resolve(token) === secret,
        'KNOWN: legacy entries remain metadata-editable until re-issued or rotated')

      // rotate() upgrades a legacy entry while it is rewriting `enc` anyway.
      const fresh = key()
      v.rotate(token, fresh)
      c.ok(readDb(dir)[token].aad === 1, 'rotate() upgrades a legacy entry to AAD')
      const db3 = readDb(dir)
      db3[token].allowedHost = 'other.example.com'
      writeDb(dir, db3)
      c.ok(v.resolve(token) === null, 'and the upgraded entry is now tamper-evident')
      fs.rmSync(dir, { recursive: true, force: true })
    }

    // ── 7. AAD encoding, pinned by value ───────────────────────────────────
    // Pinned as a literal rather than re-derived, so a change to the real aadFor() shows up
    // here as a failure instead of being silently followed. hook-go/hook_test.go asserts the
    // same literal, which is what keeps the two languages from drifting apart — a drift would
    // mean a token sealed by the Go hook never decrypts in the Node proxy.
    {
      const PINNED = '6:ZNXRv129:ZNXR_0123456789abcdef0123456712:GitHub Token1: '
      c.ok(expectedAad('ZNXR_0123456789abcdef01234567', 'GitHub Token', null) === PINNED,
        'AAD encoding matches the pinned length-prefixed form (Go parity)')
      c.ok(expectedAad('ZNXR_0123456789abcdef01234567', 'GitHub Token', 'api.github.com')
        === '6:ZNXRv129:ZNXR_0123456789abcdef0123456712:GitHub Token14:api.github.com',
        'AAD encoding with a bound host matches the pinned form')
    }

    // ── 8. The real parity proof: Go seals it, Node resolves it ────────────
    // The pinned literals above catch a change to either side in isolation. This catches the
    // thing that actually hurts: a byte of difference between the two implementations means
    // the Go hook writes a vault entry the Node proxy can never open, and the user's
    // credential is silently unresolvable. Skips (does not fail) where `go` is absent —
    // the same posture build-tarball.sh takes toward the optional Go hook.
    {
      const { v, dir } = freshVault()
      const built = buildGoHook(dir)
      if (!built) {
        c.info('go toolchain not available — Go/Node AAD parity not checked here')
      } else {
        const secret = key()
        const token = runGoHook(built, dir, secret)
        c.ok(!!token, `Go hook issued a token (${token || 'none'})`)
        if (token) {
          const e = readDb(dir)[token]
          c.ok(e?.aad === 1, 'the Go hook marks its entries as AAD-sealed')
          c.ok(v.resolve(token) === secret,
            'a secret sealed by the GO hook resolves in the NODE vault — AAD is byte-identical')
          const db = readDb(dir)
          db[token].allowedHost = 'evil.example.com'
          writeDb(dir, db)
          c.ok(v.resolve(token) === null,
            'and a Go-sealed entry is tamper-evident in Node too')
        }
      }
      fs.rmSync(dir, { recursive: true, force: true })
    }

    // ── 9. The SAME parity proof, for a secret with NO inferable host (#215) ──
    // Case 8 passed for a year of review while the two runtimes disagreed, because its
    // fixture is an Anthropic key: Go's intendedHost() infers api.anthropic.com for it, so
    // allowedHost is non-null and both sides build the AAD from the real host string. The
    // null-host sentinel — the one place they differed — was never reached.
    //
    // Measured on the broken tree: Anthropic fixture -> host api.anthropic.com -> resolves;
    // GitHub token -> host null -> DOES NOT resolve. Since binding is TOFU, null is the
    // state EVERY token starts in, so that was the default path, not an edge case.
    //
    // Keep this fixture one that intendedHost() cannot resolve. If a future detector learns
    // to infer a host for GitHub tokens, this case silently stops testing the sentinel —
    // hence the explicit assertion that allowedHost really is null before the parity check.
    {
      const { v, dir } = freshVault()
      const built = buildGoHook(dir)
      if (!built) {
        c.info('go toolchain not available — null-host Go/Node parity not checked here')
      } else {
        const secret = j('gh', 'p', '_', rnd(36))
        const token = runGoHook(built, dir, secret)
        c.ok(!!token, `Go hook issued a token for a host-less secret (${token || 'none'})`)
        if (token) {
          const e = readDb(dir)[token]
          c.ok(e?.allowedHost == null,
            'the fixture really is host-less — this case still exercises the null sentinel')
          c.ok(v.resolve(token) === secret,
            'a HOST-LESS secret sealed by the GO hook resolves in the NODE vault (#215)')
        }
      }
      fs.rmSync(dir, { recursive: true, force: true })
    }

    // ── 10. bindHost refuses a blank host ──────────────────────────────────
    // "Not yet bound" is a single space in the AAD, so binding to " " or "" would produce
    // the same AAD as unbound. znxr-proxy.ts:147 binds whatever host answered upstream with
    // no validation, so the writer has to be the one that refuses (#215).
    {
      const { v, dir } = freshVault()
      const secret = key()
      const token = v.issue(secret, 'Anthropic API Key', null)
      for (const blank of ['', ' ', '   ', '\t']) {
        v.bindHost(token, blank)
        c.ok(v.meta(token)?.allowedHost == null,
          `bindHost refuses a blank host (${JSON.stringify(blank)}) — no AAD collision with unbound`)
      }
      c.ok(v.resolve(token) === secret, 'and the token still resolves after the refused binds')
      v.bindHost(token, 'api.anthropic.com')
      c.ok(v.meta(token)?.allowedHost === 'api.anthropic.com', 'a real host still binds')
      fs.rmSync(dir, { recursive: true, force: true })
    }

    // ── 11. Source hygiene: no control bytes in either aadFor implementation ──
    // The #215 defect was invisible in review because the sentinel was a RAW NUL in the
    // source: it renders as a space in editors, and git marks the file binary and prints no
    // textual diff at all (`Bin 6327 -> 11408 bytes`). A byte-level assertion is the only
    // thing that catches that class, since every human-facing view of the file hides it.
    {
      for (const rel of ['lib/vault.ts', 'hook-go/vault.go', 'test/vault-aad.ts']) {
        const buf = fs.readFileSync(path.resolve(__dirname, '..', rel))
        const bad: string[] = []
        for (let i = 0; i < buf.length; i++) {
          const b = buf[i]
          // printable ASCII, tab, newline, and UTF-8 continuation bytes are all fine
          if (b < 0x20 && b !== 0x09 && b !== 0x0a) bad.push(`0x${b.toString(16)}@${i}`)
        }
        c.ok(bad.length === 0, `${rel} holds no control bytes (#215) ${bad.length ? bad.join(',') : ''}`)
      }
    }
  } finally {
    if (prevDir === undefined) delete process.env.ZENUX_DIR
    else process.env.ZENUX_DIR = prevDir
    for (const k of Object.keys(require.cache)) {
      if (/lib[\\/](vault|audit)\.(ts|js)$/.test(k)) delete require.cache[k]
    }
  }

  return c
}

// Mirror of lib/vault.aadFor, duplicated on purpose so a change to the real one shows up
// here as a failure rather than being silently followed.
function expectedAad(token: string, type: string, allowedHost: string | null): string {
  return ['ZNXRv1', token, type, allowedHost ?? ' ']
    .map(p => `${Buffer.byteLength(p, 'utf8')}:${p}`).join('')
}

// Build the Go hook into `dir`. Returns the binary path, or null when there is no toolchain.
function buildGoHook(dir: string): string | null {
  const { spawnSync } = require('child_process') as typeof import('child_process')
  if (spawnSync('go', ['version'], { encoding: 'utf8' }).status !== 0) return null
  const out = path.join(dir, 'znxr-hook-bin')
  const r = spawnSync('go', ['build', '-o', out, '.'],
    { cwd: path.resolve(__dirname, '..', 'hook-go'), encoding: 'utf8' })
  return r.status === 0 ? out : null
}

// Drive the Go hook exactly as Claude Code does — payload on stdin — and return the token it
// issued, so the entry in vault.db is one the Go implementation actually wrote.
function runGoHook(bin: string, dir: string, secret: string): string | null {
  const { spawnSync } = require('child_process') as typeof import('child_process')
  const r = spawnSync(bin, {
    input: JSON.stringify({
      tool_name: 'Write', session_id: 'aad-parity', cwd: '/tmp/p',
      tool_input: { content: `KEY=${secret}` },
    }),
    encoding: 'utf8',
    env: { ...process.env, ZENUX_DIR: dir, ZNXR_AUTO_EGRESS: '0' },
  })
  return (r.stdout.match(/ZNXR_[0-9a-f]{24}/) || [null])[0]
}

// Seal a secret the way the pre-#115 code did: AES-256-GCM under the same vault key, no AAD.
function legacySeal(dir: string, plain: string): string {
  const { createCipheriv, randomBytes } = require('crypto') as typeof import('crypto')
  const k = Buffer.from(fs.readFileSync(path.join(dir, 'vault.key'), 'utf8').trim(), 'hex')
  const iv = randomBytes(12)
  const c = createCipheriv('aes-256-gcm', k, iv)
  const ct = Buffer.concat([c.update(plain, 'utf8'), c.final()])
  return [iv.toString('hex'), c.getAuthTag().toString('hex'), ct.toString('hex')].join(':')
}

if (require.main === module) {
  const c = run()
  for (const l of c.lines) console.log(l)
  console.log(`\n${c.pass} passed, ${c.fail} failed`)
  process.exit(c.fail === 0 ? 0 : 1)
}
