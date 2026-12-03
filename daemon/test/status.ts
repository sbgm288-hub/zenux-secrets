// #409 — `zenux status` must never print PROTECTED while the interception boundary is
// unestablished, and must never print NOT PROTECTED on a healthy install.
//
// The regression this replaces was the second kind: the 0.3.0 shell implementation curled
// /api/status with `-H 'Host: localhost'`, lib/localguard.ts refuses a resolvable NAME (#305),
// and every healthy install therefore printed "daemon not reachable". A protection state a
// customer cannot read is a protection state they stop believing. There is no unit test that
// can catch a wrong HTTP header from the outside, so the header is gone entirely — fetchStatus
// sets none, and Node's default (`127.0.0.1:<port>`) passes the guard. What IS testable is the
// precedence ladder, which is the actual contract.
//
// SCOPE: 0.3.0. There is no broker probe and no protection-tier ladder here on purpose — those
// belong to 0.4.x, and importing them would make this command report NOT PROTECTED on exactly
// the installs 0.3.0 supports (no /usr/lib/zenux/zenux-broker anywhere on a 0.3.0 machine).
import { Checker } from './_util'

export function run(): Checker {
  const c = new Checker()
  const { classify, wiredClients } = require('../lib/status-probe') as typeof import('../lib/status-probe')

  const healthy = {
    daemon: true, proxy: true, hooks: true,
    hookClients: { claude: true, codex: false },
    gate: { ok: true, applicable: true, missing: [], modified: [], reason: null },
    ca: false, vault: true, vaultIntegrity: { error: null, skipped: 0 },
    version: '0.3.0', tokenizedFiles: [],
  }

  c.ok(classify(healthy).state === 'PROTECTED', 'a healthy install is PROTECTED')
  c.ok(classify(healthy).reason === '', 'PROTECTED carries no reason — the state IS the answer')

  // The bug that made the dashboard hero show a red dot beside green text. An untrusted system
  // CA is the NORMAL state since auto-egress (#45) scopes proxy+CA env onto the agent's own
  // commands; it is a convenience for clients that ignore proxy env, not a protection input.
  c.ok(classify({ ...healthy, ca: false }).state === 'PROTECTED', 'no system-wide CA is still PROTECTED (#45 — CA is optional)')
  c.ok(classify({ ...healthy, ca: true }).state === 'PROTECTED', 'a trusted system CA does not change the state either')

  // NOT PROTECTED: the boundary cannot be asserted at all.
  c.ok(classify(null).state === 'NOT PROTECTED', 'no daemon answer is NOT PROTECTED, never DEGRADED')
  c.ok(/127\.0\.0\.1/.test(classify(null).reason), 'the no-daemon reason names the literal loopback address, not a resolvable name (#305)')
  c.ok(classify({ ...healthy, hooks: false }).state === 'NOT PROTECTED', 'no wired client is NOT PROTECTED')
  c.ok(
    classify({ ...healthy, gate: { ok: false, applicable: true, missing: ['znxr-hook'], modified: [], reason: 'missing: znxr-hook' } }).state === 'NOT PROTECTED',
    'a gate that does not match its manifest is NOT PROTECTED (#309)',
  )
  c.ok(
    classify({ ...healthy, gate: { ok: false, applicable: false, missing: [], modified: [], reason: null } }).state === 'PROTECTED',
    'a source checkout (gate not applicable) is not reported as a damaged install',
  )

  // DEGRADED: plaintext is still withheld, but something downstream of that will fail.
  c.ok(classify({ ...healthy, proxy: false }).state === 'DEGRADED', 'a down egress proxy is DEGRADED — secrets are still withheld, tokens stop resolving')
  c.ok(classify({ ...healthy, vault: false }).state === 'DEGRADED', 'an unreadable vault is DEGRADED (the hook fails closed, #312)')
  c.ok(
    classify({ ...healthy, vaultIntegrity: { error: 'could not open vault.key', skipped: 0 } }).state === 'DEGRADED',
    'a vault integrity error is DEGRADED',
  )

  // ── the fresh install ─────────────────────────────────────────────────────
  // Found by the clean-install sandbox, and invisible on any developer machine: vault.key is
  // created LAZILY, on the first credential. `status.vault` required the file to exist, so a
  // customer who had just installed — correctly, with everything wired — was told
  // "DEGRADED: the vault is not readable" before they had protected anything at all. The
  // first sentence a new customer reads about their own install has to be true.
  const fresh = {
    ...healthy,
    vault: true,
    vaultIntegrity: { error: null, skipped: 0, keyPresent: false, entriesWithoutKey: false },
  }
  c.ok(classify(fresh).state === 'PROTECTED', 'a FRESH install (no vault.key yet, nothing protected) is PROTECTED, not DEGRADED')

  // The opposite condition, which shares the same missing file and must stay loud (#308).
  const keyLost = {
    ...healthy,
    vault: false,
    vaultIntegrity: { error: null, skipped: 0, keyPresent: false, entriesWithoutKey: true },
  }
  c.ok(classify(keyLost).state === 'NOT PROTECTED', 'vault.key missing WITH entries is NOT PROTECTED — data loss, not a degradation (#308)')
  c.ok(/restore vault\.key|backup/i.test(classify(keyLost).reason), 'and the reason names the actual recovery (restore the key), not `zenux verify`')
  c.ok(classify(keyLost).state !== classify(fresh).state,
    'the two states that share a missing vault.key are reported differently — that is the whole point')

  // Precedence, not presentation: an unwired gate outranks a down proxy. If these were reported
  // in arrival order a customer with both faults would be told about the recoverable one.
  c.ok(
    classify({ ...healthy, hooks: false, proxy: false }).state === 'NOT PROTECTED',
    'an unwired gate outranks a down proxy — the worse truth wins',
  )

  // Every reason must be actionable. A status line that names a fault without a next command
  // is a support ticket.
  for (const broken of [
    null,
    { ...healthy, hooks: false },
    { ...healthy, proxy: false },
    { ...healthy, vault: false },
    { ...healthy, gate: { ok: false, applicable: true, missing: ['znxr-hook'], modified: [], reason: 'missing: znxr-hook' } },
  ]) {
    const { state, reason } = classify(broken as any)
    c.ok(state !== 'PROTECTED' && reason.length > 20, `a non-PROTECTED state explains itself: ${state} — ${reason.slice(0, 48)}…`)
  }

  c.ok(wiredClients(healthy).join() === 'Claude Code', 'wired clients are named the way a customer recognizes them')
  c.ok(wiredClients({ ...healthy, hookClients: { claude: true, codex: true } }).length === 2, 'both clients are listed when both are wired')
  c.ok(wiredClients(null).length === 0, 'no daemon means no client list, not a crash')

  return c
}

if (require.main === module) {
  const c = run()
  for (const l of c.lines) console.log(l)
  console.log(`\n${c.pass}/${c.pass + c.fail} passed`)
  process.exit(c.fail === 0 ? 0 : 1)
}
