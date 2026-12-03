// Connect to the daemon's WebSocket exactly as the dashboard's App.tsx does
// (ws://localhost:14323/ws) and print the history it receives on connect.
// Proves the live page's data path: real audit events, delivered over WS.
import WebSocket from 'ws'

const ws = new WebSocket('ws://localhost:14323/ws')
const done = (code: number) => { try { ws.close() } catch {} process.exit(code) }

ws.on('open', () => console.log('WS connected to ws://localhost:14323/ws'))
ws.on('message', (data) => {
  let parsed: any
  try { parsed = JSON.parse(data.toString()) } catch { console.log('non-JSON'); return done(1) }
  if (Array.isArray(parsed)) {
    console.log(`history received: ${parsed.length} events`)
    for (const e of parsed) console.log(`  ${e.event}  ${e.secretType}  ${e.tool}  ${e.token}`)
    const raw = JSON.stringify(parsed)
    console.log('contains any raw FAKE secret value:', /FAKE[0-9A-Za-z]/.test(raw) && !raw.includes('ZNXR_FAKE'))
    return done(0)
  }
})
ws.on('error', (e) => { console.log('WS error:', (e as Error).message); done(1) })
setTimeout(() => { console.log('timeout — no history'); done(1) }, 5000)
