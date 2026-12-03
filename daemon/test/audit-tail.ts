// #248, at the only level where the defect can actually be driven.
//
// The reported outage: nine hours in which the daemon stayed up, /api/status reported healthy,
// the audit log kept filling, and the dashboard received nothing. The suspected mechanism is a
// WebSocket send() that throws — a half-open socket, backpressure on a stalled consumer — in
// an unguarded broadcast loop whose `seen` cursor was advanced only AFTER the loop returned.
// One throw and the poll aborts with the cursor unmoved, so the next poll retries the same
// rows, throws again, and no subscriber ever receives another event.
//
// This cannot be reproduced over a socket: killing a client's connection does NOT make the
// real `ws` library's send() throw (measured — the pre-fix code passes a socket-destroy test
// at 17/17, which is exactly why that test is not evidence). So the loop takes its clients as
// an interface and this supplies one that throws on demand. That is the difference between
// asserting the guard and hoping for it.
import { createTail, TailClient } from '../lib/audit-tail'

let pass = 0, fail = 0
const check = (cond: boolean, msg: string) => {
  console.log(`${cond ? 'PASS' : 'FAIL'}  ${msg}`)
  cond ? pass++ : fail++
}

const OPEN = 1

class FakeClient implements TailClient {
  readyState = OPEN
  received: string[] = []
  terminated = false
  constructor(private throws = false) {}
  send(msg: string): void {
    if (this.throws) throw new Error('EPIPE: socket is half-open')
    this.received.push(msg)
  }
  terminate(): void { this.terminated = true }
}

// ── the defect itself ────────────────────────────────────────────────────────
{
  const rows: any[] = []
  const clients = new Set<TailClient>()
  const bad = new FakeClient(true)
  const good = new FakeClient()
  clients.add(bad); clients.add(good)

  const tail = createTail({ readAll: () => rows, clients, open: OPEN })

  rows.push({ id: 1 })
  tail.poll()
  check(good.received.length === 1, 'a client that throws does not stop delivery to the others')
  check(!clients.has(bad), 'the throwing client is dropped from the subscriber set')
  check(bad.terminated, 'the throwing client is terminated, not left half-attached')
  check(tail.state.broadcastErrors === 1, 'the failure is counted, not swallowed silently')

  // The actual outage shape: the cursor must have moved, or every later poll replays row 1.
  check(tail.state.seen === 1, 'the cursor advances past a row whose broadcast failed')

  rows.push({ id: 2 })
  tail.poll()
  check(good.received.length === 2, 'the NEXT row is delivered — the loop is not stuck replaying')
  check(tail.state.eventsBroadcast === 2, 'both rows are counted as consumed')
}

// ── every client failing must still not wedge the loop ──────────────────────
{
  const rows: any[] = []
  const clients = new Set<TailClient>()
  clients.add(new FakeClient(true))
  const tail = createTail({ readAll: () => rows, clients, open: OPEN })

  rows.push({ id: 1 }); tail.poll()
  rows.push({ id: 2 }); tail.poll()
  check(tail.state.seen === 2 && clients.size === 0,
    'with every subscriber failing the cursor still advances and the set empties')

  const late = new FakeClient()
  clients.add(late)
  rows.push({ id: 3 }); tail.poll()
  check(late.received.length === 1, 'a subscriber attaching after a total failure receives new rows')
}

// ── the log shrinking must re-sync, not latch (#248's first half) ────────────
{
  let rows: any[] = [{ id: 1 }, { id: 2 }, { id: 3 }]
  const clients = new Set<TailClient>()
  const c = new FakeClient()
  clients.add(c)
  const tail = createTail({ readAll: () => rows, clients, open: OPEN })
  check(tail.state.seen === 3, 'the cursor starts at the existing length — history is not replayed')

  rows = []                       // truncated / rotated / replaced
  tail.poll()
  check(tail.state.seen === 0, 'a shrunk log re-syncs the cursor instead of latching above it')

  rows = [{ id: 9 }]
  tail.poll()
  check(c.received.length === 1, 'a row appended after the shrink is delivered')
}

// ── a closed client is reaped without being counted as an error ──────────────
{
  const rows: any[] = []
  const clients = new Set<TailClient>()
  const closed = new FakeClient()
  closed.readyState = 3 // CLOSED
  const open = new FakeClient()
  clients.add(closed); clients.add(open)
  const tail = createTail({ readAll: () => rows, clients, open: OPEN })
  rows.push({ id: 1 }); tail.poll()
  check(!clients.has(closed) && open.received.length === 1, 'a closed client is dropped, an open one is served')
  check(tail.state.broadcastErrors === 0, 'a cleanly-closed client is not counted as a failure')
}

// ── a failing read must not throw out of poll() ─────────────────────────────
{
  const clients = new Set<TailClient>()
  const tail = createTail<any>({ readAll: () => { throw new Error('EACCES') }, clients, open: OPEN })
  let threw = false
  try { tail.poll() } catch { threw = true }
  check(!threw, 'an unreadable log does not throw out of poll (it would kill the timer)')
  check(typeof tail.state.lastPollAt === 'string', 'a failed poll still records that it ran')
}

// ── liveness is reported truthfully ─────────────────────────────────────────
{
  const rows: any[] = []
  const clients = new Set<TailClient>()
  const tail = createTail({ readAll: () => rows, clients, open: OPEN })
  check(tail.state.lastEventAt === null, 'no events seen yet is reported as null, not as health')
  tail.poll()
  check(tail.state.lastPollAt !== null && tail.state.lastEventAt === null,
    'a poll that saw nothing updates lastPollAt but NOT lastEventAt')
  rows.push({ id: 1 }); tail.poll()
  check(tail.state.lastEventAt !== null, 'seeing a row updates lastEventAt')
  tail.noteRearm()
  check(tail.state.rearms === 1, 'watch re-arms are counted')
}

console.log(`\n${pass}/${pass + fail} passed`)
process.exit(fail === 0 ? 0 : 1)
