// Live dashboard-channel tranche (CRITICAL: the dashboard must be connected all the
// time and show interceptions live). Subscribes to the daemon's real WebSocket — the
// same channel the browser dashboard uses — fires 2 interceptions through the DEPLOYED
// hook, and asserts both arrive live over /ws. Uses the REAL ~/.zenux (not the isolated
// test dir) because it exercises the running daemon. Skips cleanly if the daemon is down.
//
// #409 — THIS TRANCHE WAS SILENTLY SKIPPING ON EVERY HEALTHY MACHINE. Every URL here named
// `localhost`, and lib/localguard.ts accepts only literal loopback ADDRESSES, because a name
// is DNS-resolvable and an address is not (#305). So the daemon correctly 403'd the probe,
// `statusUp()` returned false, and the tranche reported `pass 0 fail 0` — which reads as
// "nothing to do" in the scorecard, not as "the critical live-push check did not run".
// Measured: `curl -H 'Host: localhost' …/api/status` -> 403 while `curl …127.0.0.1…` -> 200
// at the same instant. Same root cause as the broken `zenux status`. Use the literal address.
//
// It also now asserts what the dashboard must NEVER receive: the raw credential. The masked
// preview, the length and the token are derived, non-reversible evidence; the plaintext stays
// in the vault. A test that only checks that events ARRIVE cannot see the failure where they
// arrive carrying the secret.
import { spawnSync } from 'child_process'
import * as http from 'http'
import * as os from 'os'
import * as path from 'path'
import { WebSocket } from 'ws'
import { Checker, j, rnd } from './_util'

const HOOK = path.join(os.homedir(), '.zenux', 'bin', 'znxr-hook.js')

function statusUp(): Promise<boolean> {
  return new Promise(resolve => {
    const req = http.get('http://127.0.0.1:14323/api/status', res => {
      res.resume(); resolve(res.statusCode === 200)
    })
    req.on('error', () => resolve(false))
    req.setTimeout(3000, () => { req.destroy(); resolve(false) })
  })
}

// Fire the deployed hook against the REAL vault/audit (strip any isolated ZENUX_DIR).
function fire(payload: object): boolean {
  const env = { ...process.env }; delete (env as any).ZENUX_DIR
  const r = spawnSync('node', [HOOK], { input: JSON.stringify(payload), encoding: 'utf8', env })
  try { return !!JSON.parse(r.stdout || '{}')?.hookSpecificOutput?.updatedInput } catch { return false }
}

export async function run(): Promise<Checker> {
  const c = new Checker()
  if (!(await statusUp())) {
    // Still a skip — a developer machine with no daemon running is not a defect. But it is now
    // a VISIBLE skip: a tranche that reports 0/0 is indistinguishable from one that had nothing
    // to check, which is exactly how this file went unnoticed while it ran nothing at all.
    c.note(true, 'live-dashboard: SKIPPED — no daemon on 127.0.0.1:14323. The live-push guarantee was NOT checked this run; start the daemon and re-run.')
    return c
  }

  const sess = 'live-suite-' + rnd(6)
  const S1 = j('s','k','-ant-','api03-', rnd(30))
  const S2 = j('A','K','IA', rnd(16).toUpperCase().replace(/[^A-Z0-9]/g, 'A'))

  await new Promise<void>(resolve => {
    const ws = new WebSocket('ws://127.0.0.1:14323/ws')
    const live: any[] = []
    let fired = false
    const t0 = Date.now()
    const done = () => { try { ws.close() } catch {}; resolve() }
    const timer = setTimeout(() => { c.ok(false, `live-dashboard: only ${live.length}/2 events arrived live over /ws`); done() }, 10000)

    ws.on('open', () => c.info('live-dashboard: connected to ws://127.0.0.1:14323/ws (dashboard channel)'))
    ws.on('error', e => { c.ok(false, `live-dashboard: WS error ${(e as Error).message}`); clearTimeout(timer); done() })
    ws.on('message', data => {
      let msg: any; try { msg = JSON.parse(data.toString()) } catch { return }
      if (Array.isArray(msg)) {
        if (!fired) {
          fired = true
          fire({ tool_name: 'Write', tool_input: { content: 'ANTHROPIC_API_KEY=' + S1 }, cwd: '/tmp/zlive', session_id: sess })
          fire({ tool_name: 'Bash',  tool_input: { command: 'aws configure set x ' + S2 },   cwd: '/tmp/zlive', session_id: sess })
        }
        return
      }
      if (msg?.event === 'INTERCEPTED' && msg.session === sess && Date.parse(msg.ts) >= t0 - 2000) {
        live.push(msg)
        c.ok(true, `live-dashboard: LIVE event ${live.length} over /ws — ${msg.secretType} ${msg.token} (${msg.preview})`)
        // The event carries derived evidence only. Checked on the exact bytes the browser
        // receives, per event, rather than on a summary — a leak in one field of one event
        // type is still a leak.
        const wire = JSON.stringify(msg)
        c.ok(!wire.includes(S1) && !wire.includes(S2),
          `live-dashboard: event ${live.length} carries NO raw credential over the wire`)
        c.ok(typeof msg.preview === 'string' && !S1.includes(msg.preview) && !S2.includes(msg.preview),
          `live-dashboard: event ${live.length} preview is a mask, not a substring of the credential`)
        if (live.length >= 2) { clearTimeout(timer); done() }
      }
    })
  })
  return c
}
