// #116 (C3): proves the vault survives real concurrent cross-process writers — the exact
// scenario that used to corrupt vault.db or drop entries (hook + Go hook + proxy + daemon
// all load-modify-save the same file with plain writeFileSync, no lock, no atomic rename).
//
// N worker processes each issue M distinct secrets into the SAME vault.db at once. If the
// lock/atomic-write fix works: vault.db stays valid JSON throughout, every one of N*M
// entries survives (no last-write-wins loss), and every token still resolves to the exact
// secret it was issued for.
import * as fs from 'fs'
import * as os from 'os'
import * as path from 'path'
import { spawn } from 'child_process'
import { Checker } from './_util'

const TSNODE = path.resolve(__dirname, '../node_modules/.bin/ts-node')
const WORKER = path.resolve(__dirname, 'vault-concurrency-worker.ts')
const WORKERS = 8
const SECRETS_PER_WORKER = 25

function runWorker(id: number, dir: string): Promise<string> {
  return new Promise((resolve, reject) => {
    const child = spawn(TSNODE, ['--transpile-only', WORKER, String(id), String(SECRETS_PER_WORKER)], {
      env: { ...process.env, ZENUX_DIR: dir },
    })
    let out = ''
    child.stdout.on('data', d => { out += d })
    child.on('close', code => code === 0 ? resolve(out) : reject(new Error(`worker ${id} exited ${code}`)))
    child.on('error', reject)
  })
}

async function main() {
  const c = new Checker()
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'znxr-vault-concurrency-'))

  const outputs = await Promise.all(
    Array.from({ length: WORKERS }, (_, id) => runWorker(id, dir))
  )

  // vault.db must be well-formed JSON after N concurrent writers raced on it.
  const raw = fs.readFileSync(path.join(dir, 'vault.db'), 'utf8')
  let db: Record<string, any> = {}
  let parsed = false
  try { db = JSON.parse(raw); parsed = true } catch { /* leave parsed = false */ }
  c.ok(parsed, 'vault.db is valid JSON after concurrent writers (not truncated/corrupted)')

  // No leftover .tmp files or lock file — every writer completed its rename and released.
  const leftovers = fs.readdirSync(dir).filter(f => f.includes('.tmp.') || f.endsWith('.lock'))
  c.ok(leftovers.length === 0, `no stale temp/lock files left behind (found: ${leftovers.join(', ') || 'none'})`)

  // Every token issued by every worker must have survived — this is the "lost update"
  // failure mode: a plain load-modify-save with no lock drops entries when two processes
  // save concurrently, because each writer only knows about the state it loaded.
  const expected: Array<[string, string]> = []
  for (const out of outputs) {
    for (const line of out.trim().split('\n')) {
      const [token, secret] = line.split(' ')
      if (token && secret) expected.push([token, secret])
    }
  }
  c.ok(expected.length === WORKERS * SECRETS_PER_WORKER,
    `all ${WORKERS * SECRETS_PER_WORKER} worker-reported tokens collected (got ${expected.length})`)

  const missing = expected.filter(([token]) => !db[token])
  c.ok(missing.length === 0, `no lost updates — every issued token present in vault.db (missing: ${missing.length})`)

  // Resolve a sample through the real API (isolated in this dir) to confirm the ciphertext
  // saved under concurrency still decrypts to the exact secret it was issued for.
  process.env.ZENUX_DIR = dir
  delete require.cache[require.resolve('../lib/vault')]
  const vault = require('../lib/vault')
  const sample = expected.filter((_, i) => i % 7 === 0)
  const mismatches = sample.filter(([token, secret]) => vault.resolve(token) !== secret)
  c.ok(mismatches.length === 0, `sampled tokens resolve to their exact issued secret (checked ${sample.length})`)

  for (const l of c.lines) console.log(l)
  process.exit(c.fail ? 1 : 0)
}

main().catch(e => { console.error(e); process.exit(1) })
