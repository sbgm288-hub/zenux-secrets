// The daemon's audit tail: read new rows, push them to subscribers, and record enough about
// itself that "healthy" can be distinguished from "silent" (#248).
//
// This lives in lib/ rather than inside znxr-daemon.ts because the failure it guards against
// cannot be driven from outside the process. A WebSocket whose send() throws is the whole
// defect, and no network-level test can make the real `ws` library throw on demand — killing
// a client's socket does not do it (verified: the pre-fix code passes a socket-destroy test).
// So the loop takes its clients as an interface and the test supplies one that throws.
//
// The outage this comes from: nine hours in which the process stayed up, /api/status kept
// reporting healthy, the audit log kept filling, and the dashboard received nothing. Only a
// restart fixed it. What made it survivable-but-invisible is that nothing here recorded
// whether it was working — only that the process existed.

export interface TailClient {
  readyState: number
  send(msg: string): void
  terminate?(): void
}

export interface TailState {
  seen: number
  lastPollAt: string | null
  lastEventAt: string | null
  eventsBroadcast: number
  rearms: number
  broadcastErrors: number
}

export interface TailOptions<E> {
  /** Read the whole log. The tail compares lengths, so this must be cheap enough to poll. */
  readAll: () => E[]
  /** Live subscribers. Mutated in place — a client that cannot be written to is removed. */
  clients: Set<TailClient>
  /** The WebSocket OPEN readyState value (1); injectable so a test needs no ws import. */
  open: number
  serialize?: (ev: E) => string
}

export interface Tail<E> {
  state: TailState
  /** Consume any new rows and push them. Never throws. */
  poll(): void
  broadcast(ev: E): void
  /** Count an fs.watch re-arm (log replaced by rename). */
  noteRearm(): void
}

export function createTail<E>(opts: TailOptions<E>): Tail<E> {
  const serialize = opts.serialize ?? ((e: E) => JSON.stringify(e))

  // Guarded, because this runs at daemon startup: an unreadable log here used to throw before
  // the server ever listened, so a permissions problem on audit.jsonl took the whole daemon
  // down at boot rather than degrading the one feature that needs it. Starting at 0 is the
  // safe reading — the first successful poll re-syncs the cursor to the real length, and until
  // then nothing is broadcast because nothing can be read.
  const initial = (() => { try { return opts.readAll().length } catch { return 0 } })()

  const state: TailState = {
    seen: initial,
    lastPollAt: null,
    lastEventAt: null,
    eventsBroadcast: 0,
    rearms: 0,
    broadcastErrors: 0,
  }

  // One bad client must not silence every client. This was an unguarded loop: a single
  // send() that threw aborted the whole broadcast, and because `seen` was advanced only after
  // it returned, the next poll retried the same rows and threw again — forever.
  function broadcast(ev: E): void {
    const msg = serialize(ev)
    for (const ws of [...opts.clients]) {
      if (ws.readyState !== opts.open) { opts.clients.delete(ws); continue }
      try {
        ws.send(msg)
      } catch {
        state.broadcastErrors++
        opts.clients.delete(ws)
        try { ws.terminate?.() } catch { /* already gone */ }
      }
    }
  }

  function poll(): void {
    state.lastPollAt = new Date().toISOString()
    let all: E[]
    try { all = opts.readAll() } catch { state.broadcastErrors++; return }

    // The log can SHRINK — rows cleaned out by hand, rotation, or an atomic replace by
    // rename. `seen` is a high-water mark, so without this re-sync it can exceed the file's
    // real length and the comparison below is never true again: the dashboard goes silent
    // permanently while everything reports healthy.
    if (all.length < state.seen) state.seen = all.length
    if (all.length <= state.seen) return

    const fresh = all.slice(state.seen)
    // Advance BEFORE broadcasting. Losing one push to a broken socket is the correct trade
    // against a loop that re-sends the same rows forever and never reaches the next one.
    state.seen = all.length
    for (const ev of fresh) broadcast(ev)
    state.eventsBroadcast += fresh.length
    state.lastEventAt = new Date().toISOString()
  }

  return { state, poll, broadcast, noteRearm: () => { state.rearms++ } }
}
