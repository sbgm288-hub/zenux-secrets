// Zenux secret-detection test runner. Runs every tranche in an isolated ZENUX_DIR,
// prints one scorecard, and exits non-zero on any HARD failure (regression). Soft
// findings (coverage gaps, expected evasions) are reported but do not fail the gate.
// This is what apps/installer/build-tarball.sh runs before shipping a tarball.
import * as fs from 'fs'
import * as os from 'os'
import * as path from 'path'
import { spawnSync } from 'child_process'

// Isolate vault/audit BEFORE any lib that reads ZENUX_DIR at import time.
if (!process.env.ZENUX_DIR) process.env.ZENUX_DIR = fs.mkdtempSync(path.join(os.tmpdir(), 'znxr-suite-'))

async function main() {
  // eslint-disable-next-line @typescript-eslint/no-var-requires
  const { Checker } = require('./_util')
  type C = InstanceType<typeof Checker>

  const sync: Array<[string, () => any]> = [
    ['guarantees',         () => require('./guarantees').run()],
    ['detection coverage', () => require('./coverage').run()],
    ['false positives',    () => require('./false-positives').run()],
    ['hook paths',         () => require('./hook-paths').run()],
    ['evasion surface',    () => require('./evasion').run()],
    ['fail-safe',          () => require('./failsafe').run()],
    ['vault AAD (#115)',   () => require('./vault-aad').run()],
    ['audit dedup (#242)', () => require('./audit-dedup').run()],
    ['key custody (#114)', () => require('./key-custody').run()],
    ['vault unreadable (#209)', () => require('./vault-unreadable').run()],
    ['vault key loss (#308)', () => require('./key-loss').run()],
    ['gate integrity (#309)', () => require('./gate-integrity').run()],
    ['local address consistency (#305)', () => require('./local-address-consistency').run()],
    ['vercel root config matches installer config', () => require('./vercel-root-config').run()],
    ['installer warns on an unusable vault or a foreign daemon', () => require('./install-checks').run()],
    ['windows zenux command dispatch (#263)', () => require('./cli-dispatch').run()],
    ['vault AAD migration (#115/#304)', () => require('./vault-aad-migration').run()],
    ['invisible-character evasion (#206)', () => require('./invisible-evasion').run()],
    ['loud fail-open (#205/#207)', () => require('./loud-fail-open').run()],
    ['userinfo host (#244)', () => require('./userinfo-host').run()],
    ['issue upgrade (#195)', () => require('./issue-upgrade').run()],
    ['installed version',  () => require('./version').run()],
    ['plugin parity',      () => require('./plugin-parity').run()],
    ['plugin runtime',     () => require('./plugin-runtime').run()],
    ['plugin bundle freshness', () => require('./plugin-bundle-freshness').run()],
    ['hook latency',       () => require('./hook-latency').run()],
    ['status ladder (#409)', () => require('./status').run()],
    ['demo fixture (#409)', () => require('./demo-fixture').run()],
    ['event vocabulary (#409)', () => require('./event-vocabulary').run()],
    ['version consistency (#411)', () => require('./version-consistency').run()],
  ]

  let hardPass = 0, hardFail = 0, soft = 0
  const blocks: Array<{ name: string; c: C }> = []

  for (const [name, fn] of sync) {
    let c: C
    try { c = fn() } catch (e) { c = new Checker(); c.ok(false, `tranche threw: ${(e as Error).message}`) }
    blocks.push({ name, c }); hardPass += c.pass; hardFail += c.fail; soft += c.soft
  }

  // Legacy standalone tests — each in its own fresh dir, via exit code.
  // Standalone tests — each in its own fresh dir, via exit code. `..`-relative live in
  // daemon/ (core/hook); `test/`-relative are the heavier subsystem proofs (egress,
  // uninstall) that bind ports / spawn subprocesses, kept out of the in-process tranches.
  const { spawnTs } = require('./_tsnode')  // #180: cross-platform ts-node spawn
  const standalone: Array<[string, string]> = [
    ['legacy:test-core', path.resolve(__dirname, '..', 'test-core.ts')],
    ['legacy:validate-hook', path.resolve(__dirname, '..', 'validate-hook.ts')],
    ['vault:concurrency', path.resolve(__dirname, 'vault-concurrency.ts')],
    ['vault:concurrency-cross', path.resolve(__dirname, 'vault-concurrency-cross.ts')],
    ['egress:proxy-loopback', path.resolve(__dirname, '..', 'znxr-proxy-test.ts')],
    ['egress:launch-e2e', path.resolve(__dirname, 'egress-launch-e2e.ts')],
    ['egress:boundary-wire', path.resolve(__dirname, 'boundary-wire.ts')],
    ['egress:raw-boundary', path.resolve(__dirname, 'raw-egress-boundary.ts')],
    ['egress:route-parity', path.resolve(__dirname, 'egress-route-parity.ts')],
    ['egress:client-compat', path.resolve(__dirname, 'proxy-client-compat.ts')],
    ['egress:env-precedence', path.resolve(__dirname, 'proxy-env-precedence.ts')],
    ['egress:hardening', path.resolve(__dirname, 'egress-hardening.ts')],
    ['egress:audit-redaction', path.resolve(__dirname, 'audit-redaction.ts')],
    ['egress:route-bypass', path.resolve(__dirname, 'egress-route-bypass.ts')],
    ['claims:gate', path.resolve(__dirname, 'claims-gate.ts')],
    ['proxy-hardening', path.resolve(__dirname, 'proxy-hardening.ts')],
    ['security:vault-dir-perms', path.resolve(__dirname, 'vault-dir-perms.ts')],
    ['security:daemon-pid-safety', path.resolve(__dirname, 'daemon-pid-safety.ts')],
    ['security:verify-wiring', path.resolve(__dirname, 'verify-wiring.ts')],
    ['security:matcher-coverage', path.resolve(__dirname, 'matcher-coverage.ts')],
    ['security:double-wiring', path.resolve(__dirname, 'double-wiring.ts')],
    ['security:wiring-scope', path.resolve(__dirname, 'wiring-scope.ts')],
    ['security:prompt-hook', path.resolve(__dirname, 'prompt-hook.ts')],
    ['security:codex-wiring', path.resolve(__dirname, 'codex-wiring.ts')],
    ['security:number-fidelity', path.resolve(__dirname, 'number-fidelity.ts')],
    ['security:degraded-visible', path.resolve(__dirname, 'degraded-visible.ts')],
    ['hook:tokenized-file-claim', path.resolve(__dirname, 'tokenized-file-claim.ts')],
    ['daemon:audit-tail', path.resolve(__dirname, 'audit-tail.ts')],
    ['daemon:watcher-liveness', path.resolve(__dirname, 'watcher-liveness.ts')],
    ['security:rotate-guard', path.resolve(__dirname, 'rotate-guard.ts')],
    ['security:restore-guard', path.resolve(__dirname, 'restore-guard.ts')],
    ['security:gcm-tag-length', path.resolve(__dirname, 'gcm-tag-length.ts')],
    ['security:cloud-sync', path.resolve(__dirname, 'cloud-sync.ts')],
    ['vault:preview-migration', path.resolve(__dirname, 'preview-migration.ts')],
    ['daemon-api-guard', path.resolve(__dirname, 'localguard.ts')],
    ['uninstall', path.resolve(__dirname, 'uninstall-validate.ts')],
    ['installer:checksum-verify', path.resolve(__dirname, 'installer-checksum.ts')],
    ['installer:safe-activation', path.resolve(__dirname, 'installer-safe-activation.ts')],
    ['installer:retired-line-guard', path.resolve(__dirname, 'installer-retired-line-guard.ts')],
    ['installer:landing-https-gate', path.resolve(__dirname, 'installer-landing-https-gate.ts')],
    ['demo:fresh-clone', path.resolve(__dirname, 'demo-fresh-clone.ts')],
    ['installer:landing-links', path.resolve(__dirname, 'landing-links.ts')],
  ]
  for (const [name, file] of standalone) {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'znxr-standalone-'))
    // The egress tests re-originate to a Zenux-CA origin, so ONLY they opt into trusting
    // the local CA upstream (#66). proxy-hardening deliberately runs WITHOUT it to prove
    // the hardened production default (reject Zenux-CA upstream; withhold over cleartext).
    const egressEnv = name.startsWith('egress') ? { ZNXR_TRUST_LOCAL_UPSTREAM: '1' } : {}
    const r = spawnTs(file, { encoding: 'utf8', env: { ...process.env, ZENUX_DIR: dir, ...egressEnv } })
    const c = new Checker(); c.ok(r.status === 0, `${name} passed`)
    if (r.status !== 0) c.info((r.stdout || r.stderr || '').trim().split('\n').slice(-3).join(' | '))
    blocks.push({ name, c }); r.status === 0 ? hardPass++ : hardFail++
  }

  // Live dashboard channel (real daemon; skips if down).
  try {
    const c: C = await require('./live-dashboard').run()
    blocks.push({ name: 'live dashboard', c }); hardPass += c.pass; hardFail += c.fail; soft += c.soft
  } catch (e) {
    const c = new Checker(); c.ok(false, `live-dashboard threw: ${(e as Error).message}`)
    blocks.push({ name: 'live dashboard', c }); hardFail += c.fail
  }

  for (const b of blocks) {
    console.log(`\n### ${b.name}`)
    for (const l of b.c.lines) console.log(l)
  }

  console.log('\n========================= SCORECARD =========================')
  for (const b of blocks) {
    const tag = b.c.fail ? 'FAIL' : 'ok'
    console.log(`  ${tag.padEnd(4)} ${b.name.padEnd(22)} pass ${b.c.pass}  fail ${b.c.fail}  gaps ${b.c.soft}`)
  }
  console.log('  -----------------------------------------------------------')
  console.log(`  TOTAL  hard-pass ${hardPass}  hard-fail ${hardFail}  soft-gaps ${soft}`)
  console.log(`  VERDICT: ${hardFail === 0 ? 'PASS — safe to ship' : 'FAIL — do not ship'}`)
  console.log('=============================================================')
  process.exit(hardFail === 0 ? 0 : 1)
}

main().catch(e => { console.error(e); process.exit(1) })
