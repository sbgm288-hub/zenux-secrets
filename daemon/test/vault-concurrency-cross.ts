// #116, the half the within-runtime tests cannot reach: does the lock serialize GO against
// NODE?
//
// `vault-concurrency.ts` races Node worker processes; `hook_test.go`'s
// TestVaultConcurrentIssueNoLostUpdates races Go goroutines. Both pass even if the two
// runtimes use DIFFERENT lock files, or if one of them takes no lock at all — each only ever
// proves a runtime serializes against itself. The claim that matters is the cross-runtime one,
// because that is the configuration that actually ships: the Go PreToolUse hook and the Node
// PostToolUse hook / proxy / daemon all load-modify-save the same vault.db, and on a single
// tool call more than one of them runs.
//
// So: launch real Go hook processes and real Node writer processes SIMULTANEOUSLY against one
// ZENUX_DIR and assert nothing is lost. Skips (does not fail) where `go` is absent, the same
// posture build-tarball.sh takes toward the optional Go hook.
import * as fs from 'fs'
import * as os from 'os'
import * as path from 'path'
import { spawn, spawnSync } from 'child_process'
import { Checker, j, rnd } from './_util'

const TSNODE = path.resolve(__dirname, '../node_modules/.bin/ts-node')
const WORKER = path.resolve(__dirname, 'vault-concurrency-worker.ts')
const GO_PROCS = 6
const NODE_WORKERS = 4
const SECRETS_PER_NODE_WORKER = 15

function buildGoHook(dir: string): string | null {
  if (spawnSync('go', ['version'], { encoding: 'utf8' }).status !== 0) return null
  const out = path.join(dir, 'znxr-hook-bin')
  const r = spawnSync('go', ['build', '-o', out, '.'],
    { cwd: path.resolve(__dirname, '..', 'hook-go'), encoding: 'utf8' })
  return r.status === 0 ? out : null
}

// One Go hook invocation carrying `count` distinct secrets, exactly as Claude Code drives it.
function runGo(bin: string, dir: string, secrets: string[]): Promise<string[]> {
  return new Promise((resolve, reject) => {
    const child = spawn(bin, [], { env: { ...process.env, ZENUX_DIR: dir, ZNXR_AUTO_EGRESS: '0' } })
    let out = ''
    child.stdout.on('data', d => { out += d })
    child.on('error', reject)
    child.on('close', () => resolve(out.match(/ZNXR_[0-9a-f]{24}/g) || []))
    child.stdin.write(JSON.stringify({
      tool_name: 'Write', session_id: 'cross', cwd: '/tmp/crossproject',
      tool_input: { content: secrets.map((s, i) => `KEY_${i}=${s}`).join('\n') },
    }))
    child.stdin.end()
  })
}

function runNode(id: number, dir: string): Promise<string> {
  return new Promise((resolve, reject) => {
    const child = spawn(TSNODE, ['--transpile-only', WORKER, String(id), String(SECRETS_PER_NODE_WORKER)], {
      env: { ...process.env, ZENUX_DIR: dir },
    })
    let out = ''
    child.stdout.on('data', d => { out += d })
    child.on('close', code => code === 0 ? resolve(out) : reject(new Error(`node worker ${id} exited ${code}`)))
    child.on('error', reject)
  })
}

async function main() {
  const c = new Checker()
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'znxr-cross-'))

  const bin = buildGoHook(dir)
  if (!bin) {
    c.info('go toolchain not available — cross-runtime vault locking not checked here')
    for (const l of c.lines) console.log(l)
    process.exit(0)
  }

  // Fragment-assembled so the live gate cannot tokenize this file's own fixtures.
  const goSecrets: string[][] = Array.from({ length: GO_PROCS }, () =>
    Array.from({ length: 4 }, () => j('gh', 'p', '_', rnd(36))))

  // Interleave both runtimes in one Promise.all so they genuinely overlap in time, rather
  // than running one group and then the other.
  const results = await Promise.all([
    ...goSecrets.map(s => runGo(bin, dir, s)),
    ...Array.from({ length: NODE_WORKERS }, (_, id) => runNode(id, dir)),
  ])

  const goTokens = (results.slice(0, GO_PROCS) as string[][]).flat()
  const nodeOut = results.slice(GO_PROCS) as string[]

  const nodePairs: Array<[string, string]> = []
  for (const out of nodeOut) {
    for (const line of out.trim().split('\n')) {
      const [token, secret] = line.split(' ')
      if (token && secret) nodePairs.push([token, secret])
    }
  }

  const raw = fs.readFileSync(path.join(dir, 'vault.db'), 'utf8')
  let db: Record<string, any> = {}
  let parsed = false
  try { db = JSON.parse(raw); parsed = true } catch { /* parsed stays false */ }
  c.ok(parsed, 'vault.db is valid JSON after GO and NODE processes raced on it')

  const leftovers = fs.readdirSync(dir).filter(f => f.includes('.tmp.') || f.endsWith('.lock'))
  c.ok(leftovers.length === 0, `no stale temp/lock files (found: ${leftovers.join(', ') || 'none'})`)

  c.ok(goTokens.length === GO_PROCS * 4,
    `every Go process tokenized its secrets (${goTokens.length}/${GO_PROCS * 4})`)
  c.ok(nodePairs.length === NODE_WORKERS * SECRETS_PER_NODE_WORKER,
    `every Node worker reported its tokens (${nodePairs.length}/${NODE_WORKERS * SECRETS_PER_NODE_WORKER})`)

  // The actual assertion: neither runtime's writes were clobbered by the other's.
  const goMissing = goTokens.filter(t => !db[t])
  c.ok(goMissing.length === 0,
    `no GO-issued entry lost to a concurrent NODE writer (missing: ${goMissing.length})`)

  const nodeMissing = nodePairs.filter(([t]) => !db[t])
  c.ok(nodeMissing.length === 0,
    `no NODE-issued entry lost to a concurrent GO writer (missing: ${nodeMissing.length})`)

  // And the survivors are not just present but intact — a torn write could leave an entry
  // whose ciphertext no longer authenticates under its own metadata.
  process.env.ZENUX_DIR = dir
  delete require.cache[require.resolve('../lib/vault')]
  const vault = require('../lib/vault')
  const badNode = nodePairs.filter(([t, s]) => vault.resolve(t) !== s)
  c.ok(badNode.length === 0, `Node-issued entries still resolve exactly (checked ${nodePairs.length})`)

  const badGo = goTokens.filter(t => vault.resolve(t) === null)
  c.ok(badGo.length === 0,
    `GO-issued entries still open in NODE after the race (failed: ${badGo.length})`)

  fs.rmSync(dir, { recursive: true, force: true })
  for (const l of c.lines) console.log(l)
  process.exit(c.fail ? 1 : 0)
}

main().catch(e => { console.error(e); process.exit(1) })
