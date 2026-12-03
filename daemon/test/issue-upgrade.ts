// Re-issue upgrades a weaker vault entry instead of discarding the better one (#195).
//
// The bug: `issue()` was first-write-wins, and the token is a deterministic HMAC of the
// secret, so whichever path saw a secret FIRST owned its entry forever, across every future
// session. The PostToolUse hook passed neither a host nor evidence — and ordering favours it,
// because a secret usually appears in tool OUTPUT (`cat .env`, an API response, `git remote
// -v`) before it appears in tool INPUT. Live evidence on the issue: an entry created by the
// post-hook with no preview/secretLength/caughtVia/field/project, for an Anthropic key whose
// detector carries `host: api.anthropic.com` and should have bound at capture. It then bound
// by TOFU two minutes later — to whatever asked first.
//
// Two upgrade kinds, deliberately asymmetric:
//   - evidence sits OUTSIDE the AAD -> filled in directly.
//   - allowedHost is INSIDE the AAD (#115) -> requires a VERIFIED re-seal, because re-sealing
//     blind would launder a tampered entry into a valid one.
//
// Fixtures are assembled at runtime from fragments so the live gate cannot tokenize this
// file's own inputs (daemon/test/_util.ts, and the #40 incident).

import * as fs from 'fs'
import * as os from 'os'
import * as path from 'path'
import { Checker, j, rnd } from './_util'

const anthropic = () => j('s', 'k', '-ant-', 'api03-', rnd(30))

function freshVault(): { v: typeof import('../lib/vault'); dir: string } {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'znxr-upg-'))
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

// Build the Go hook. Returns null where there is no toolchain (skip, don't fail) — the same
// posture build-tarball.sh takes toward the optional Go hook.
function buildGoHook(dir: string): string | null {
  const { spawnSync } = require('child_process') as typeof import('child_process')
  if (spawnSync('go', ['version'], { encoding: 'utf8' }).status !== 0) return null
  const out = path.join(dir, 'znxr-hook-bin')
  const r = spawnSync('go', ['build', '-o', out, '.'],
    { cwd: path.resolve(__dirname, '..', 'hook-go'), encoding: 'utf8' })
  return r.status === 0 ? out : null
}

function runGoHook(bin: string, dir: string, text: string): string | null {
  const { spawnSync } = require('child_process') as typeof import('child_process')
  const r = spawnSync(bin, {
    input: JSON.stringify({
      tool_name: 'Write', session_id: 'issue-upgrade', cwd: '/tmp/myproject',
      tool_input: { content: text },
    }),
    encoding: 'utf8',
    env: { ...process.env, ZENUX_DIR: dir, ZNXR_AUTO_EGRESS: '0' },
  })
  return (r.stdout.match(/ZNXR_[0-9a-f]{24}/) || [null])[0]
}

export function run(): Checker {
  const c = new Checker()
  const prevDir = process.env.ZENUX_DIR

  try {
    // ── 1. The reported ordering: OUTPUT first (weak), then INPUT (strong) ──
    // This is the case from the issue. Before the fix the second call was a no-op and the
    // token stayed unbound and blank forever.
    {
      const { v, dir } = freshVault()
      const secret = anthropic()

      // as the PostToolUse hook now calls it: canonical detector host, full evidence
      const t1 = v.issue(secret, 'Anthropic API Key', null, {})
      const before = readDb(dir)[t1]
      c.ok(before.allowedHost === null, 'a host-less first sighting starts unbound')
      c.ok(before.preview == null, 'and starts with no evidence')

      // later, the PreToolUse hook sees the same secret with the real host + evidence
      const t2 = v.issue(secret, 'Anthropic API Key', 'api.anthropic.com', {
        preview: 'sk-ant-api03••••WXYZ', secretLength: secret.length,
        caughtVia: 'Bash', field: 'command', project: 'myproject',
      })
      c.ok(t2 === t1, 'the token is unchanged — deterministic HMAC, so the user\'s files stay valid')

      const after = readDb(dir)[t1]
      c.ok(after.allowedHost === 'api.anthropic.com',
        'the later, better sighting UPGRADES the binding (#195) — was silently discarded before')
      c.ok(after.preview === 'sk-ant-api03••••WXYZ', 'evidence: preview backfilled')
      c.ok(after.secretLength === secret.length, 'evidence: secretLength backfilled')
      c.ok(after.caughtVia === 'Bash', 'evidence: caughtVia backfilled')
      c.ok(after.field === 'command', 'evidence: field backfilled')
      c.ok(after.project === 'myproject', 'evidence: project backfilled')

      c.ok(v.resolve(t1) === secret,
        'and the re-sealed entry still decrypts — the AAD was rebuilt, not just assigned')
      fs.rmSync(dir, { recursive: true, force: true })
    }

    // ── 2. A binding is never re-pointed ───────────────────────────────────
    // The upgrade must be one-way. If a later sighting could move an existing binding, an
    // attacker who gets a secret re-detected in text they control would own the destination.
    {
      const { v, dir } = freshVault()
      const secret = anthropic()
      const t = v.issue(secret, 'Anthropic API Key', 'api.anthropic.com', { preview: 'first' })
      v.issue(secret, 'Anthropic API Key', 'evil.example.com', { preview: 'second' })

      c.ok(v.meta(t)?.allowedHost === 'api.anthropic.com',
        'a NON-null allowedHost is never re-pointed by a later issue()')
      c.ok(v.meta(t)?.preview === 'first',
        'and evidence already present is not overwritten — only missing fields are filled')
      c.ok(v.resolve(t) === secret, 'the token still resolves')
      fs.rmSync(dir, { recursive: true, force: true })
    }

    // ── 3. Re-issue must NOT launder a tampered entry ──────────────────────
    // The sharp one. The upgrade re-seals under a new AAD, and the caller hands in the
    // plaintext, so the lazy implementation ("just re-encrypt what I was given") would REPAIR
    // an attacker's metadata edit into a valid entry — turning #195's fix into a bypass of
    // #115. Verify-before-reseal is what stops it.
    {
      const { v, dir } = freshVault()
      const secret = anthropic()
      const t = v.issue(secret, 'Anthropic API Key', null, {})

      const db = readDb(dir)
      db[t].allowedHost = 'evil.example.com'   // breaks the tag, but the field reads as bound
      db[t].allowedHost = null                 // ...and now blanked again, to invite an upgrade
      db[t].type = 'Generic Secret'            // the actual tamper: type is inside the AAD
      writeDb(dir, db)

      const encBefore = readDb(dir)[t].enc
      v.issue(secret, 'Anthropic API Key', 'api.anthropic.com', { preview: 'x' })
      const post = readDb(dir)[t]

      c.ok(post.enc === encBefore,
        'a tampered entry is left EXACTLY as found — re-issue does not re-seal it (#195/#115)')
      c.ok(post.allowedHost === null, 'and it is not given a binding it did not earn')
      c.ok(v.resolve(t) === null, 'it still fails authentication — the tamper was not laundered')
      c.ok(audit(dir).some(e => e.event === 'VAULT_TAMPERED'),
        'and the refusal is recorded, not silent (#109)')
      fs.rmSync(dir, { recursive: true, force: true })
    }

    // ── 4. Legacy (pre-#115) entries upgrade too ───────────────────────────
    // An entry with no `aad` marker was sealed without AAD. The upgrade has to decrypt it
    // WITHOUT one and re-seal it WITH one, or upgrading Zenux would brick it.
    {
      const { v, dir } = freshVault()
      const secret = anthropic()
      const t = v.issue(secret, 'Anthropic API Key', null, {})
      const db = readDb(dir)
      const { createCipheriv, randomBytes } = require('crypto') as typeof import('crypto')
      const k = Buffer.from(fs.readFileSync(path.join(dir, 'vault.key'), 'utf8').trim(), 'hex')
      const iv = randomBytes(12)
      const ci = createCipheriv('aes-256-gcm', k, iv)
      const ct = Buffer.concat([ci.update(secret, 'utf8'), ci.final()])
      db[t].enc = [iv.toString('hex'), ci.getAuthTag().toString('hex'), ct.toString('hex')].join(':')
      delete db[t].aad
      writeDb(dir, db)

      v.issue(secret, 'Anthropic API Key', 'api.anthropic.com', { preview: 'p' })
      const up = readDb(dir)[t]
      c.ok(up.allowedHost === 'api.anthropic.com', 'a legacy entry gains the binding')
      c.ok(up.aad === 1, 'and is upgraded to AAD while its ciphertext is being rewritten anyway')
      c.ok(v.resolve(t) === secret, 'and still resolves afterwards')
      fs.rmSync(dir, { recursive: true, force: true })
    }

    // ── 5. Go/Node parity: the GO hook performs the same upgrade ───────────
    // Both runtimes write the same vault.db and either can see a secret first. The Node
    // post-hook creating the weak entry and the Go PreToolUse hook (the one the CLI actually
    // installs) upgrading it is the REAL shipped ordering, so it has to work across the
    // language boundary — which is why Go needed a decryptSecret() to verify before re-sealing.
    {
      const { v, dir } = freshVault()
      const built = buildGoHook(dir)
      if (!built) {
        c.info('go toolchain not available — Go-side issue() upgrade not checked here')
      } else {
        const secret = anthropic()
        // weak entry first, exactly as the Node PostToolUse hook would have written it
        const t = v.issue(secret, 'Anthropic API Key', null, {})
        c.ok(readDb(dir)[t].allowedHost === null, 'Node wrote the weak, unbound entry')

        // now the Go hook sees the same secret in tool INPUT and infers the canonical host
        const t2 = runGoHook(built, dir, `ANTHROPIC_API_KEY=${secret}`)
        c.ok(t2 === t, 'the Go hook derives the same token (HMAC parity)')

        const after = readDb(dir)[t]
        c.ok(after.allowedHost === 'api.anthropic.com',
          'the GO hook upgraded the binding written by NODE (#195 cross-runtime)')
        c.ok(after.caughtVia === 'Write', 'and backfilled evidence')
        c.ok(v.resolve(t) === secret,
          'and NODE can still open what GO re-sealed — AAD parity holds through the upgrade')
      }
      fs.rmSync(dir, { recursive: true, force: true })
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

if (require.main === module) {
  const c = run()
  for (const l of c.lines) console.log(l)
  console.log(`\n${c.pass} passed, ${c.fail} failed`)
  process.exit(c.fail === 0 ? 0 : 1)
}
