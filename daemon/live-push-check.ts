// Prove the live-push path: connect to the daemon WS, then append one new
// interception event (same ZENUX_DIR) and confirm the daemon broadcasts it as a
// single live event object — i.e. it "pops up" on the dashboard in real time.
import WebSocket from 'ws'
import { append, newEvent } from './lib/audit'

const ws = new WebSocket('ws://localhost:14323/ws')
let gotHistory = false
const done = (code: number, msg: string) => { console.log(msg); try { ws.close() } catch {} process.exit(code) }

ws.on('open', () => console.log('connected'))
ws.on('message', (data) => {
  const parsed = JSON.parse(data.toString())
  if (Array.isArray(parsed)) {
    gotHistory = true
    console.log(`history: ${parsed.length} events; now firing a NEW interception...`)
    // Fire a fresh event AFTER connect; the daemon's watcher should push it.
    setTimeout(() => append(newEvent({ event: 'INTERCEPTED', tool: 'Bash', secretType: 'GitHub Token', token: 'ZNXR_livepushtest000000000' })), 300)
    return
  }
  // single object = live push
  if (gotHistory && parsed.event === 'INTERCEPTED' && parsed.secretType === 'GitHub Token') {
    done(0, `LIVE PUSH received: ${parsed.event} ${parsed.secretType} ${parsed.token}`)
  }
})
ws.on('error', (e) => done(1, 'WS error: ' + (e as Error).message))
setTimeout(() => done(1, 'timeout — no live push'), 6000)
