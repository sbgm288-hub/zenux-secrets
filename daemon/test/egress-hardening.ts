// #380 follow-ups: the parts of the egress boundary that are easy to assume and expensive to be
// wrong about — redirects, host normalization, chunked/streamed bodies, and what happens when
// the boundary itself is unavailable.
//
// Everything is loopback. The "attacker" origin is 127.0.0.2, which is deliberately NOT in the
// hook's NO_PROXY list, so it stands in for an internet host without anything leaving the box.
process.env.ZNXR_TRUST_LOCAL_UPSTREAM = process.env.ZNXR_TRUST_LOCAL_UPSTREAM || '1'

import * as http from 'http'
import * as https from 'https'
import * as net from 'net'
import * as tls from 'tls'
import * as fs from 'fs'
import * as crypto from 'crypto'

// eslint-disable-next-line @typescript-eslint/no-var-requires
const { ensureCA, certForHost, caCertPath } = require('../lib/ca')
// eslint-disable-next-line @typescript-eslint/no-var-requires
const vault = require('../lib/vault')
// eslint-disable-next-line @typescript-eslint/no-var-requires
const { start } = require('../znxr-proxy')
// eslint-disable-next-line @typescript-eslint/no-var-requires
const { normalizeHost } = require('../znxr-proxy')

const PROXY = 14491
const BOUND_PORT = 8491      // the token's bound host
const OTHER_PORT = 8492      // an unrelated host
const BOUND = '127.0.0.1'
const OTHER = '127.0.0.2'

let pass = 0, fail = 0
const ok = (c: boolean, m: string) => { c ? pass++ : fail++; console.log(`  ${c ? 'PASS' : 'FAIL'}  ${m}`) }
const section = (s: string) => console.log(`\n=== ${s} ===`)

const seen: Record<string, string> = {}
function origin(ip: string, port: number, handler?: (q: http.IncomingMessage, r: http.ServerResponse) => boolean) {
  const { key, cert } = certForHost(ip)
  const srv = https.createServer({ key, cert }, (q, r) => {
    const chunks: Buffer[] = []
    q.on('data', c => chunks.push(c as Buffer))
    q.on('end', () => {
      seen[`${ip}${q.url}`] = Buffer.concat(chunks).toString('binary') + '||' + JSON.stringify(q.headers)
      if (handler && handler(q, r)) return
      r.writeHead(200, { 'content-type': 'text/plain' }); r.end('ok')
    })
  })
  return new Promise<https.Server>(res => srv.listen(port, ip, () => res(srv)))
}

// One request through the real proxy over a real CONNECT tunnel.
function via(host: string, port: number, opts: { path?: string; headers?: Record<string, string>; body?: Buffer | string; connectHost?: string })
: Promise<{ status: number; text: string }> {
  return new Promise((resolve, reject) => {
    const c = net.connect(PROXY, '127.0.0.1', () => {
      c.write(`CONNECT ${opts.connectHost || host}:${port} HTTP/1.1\r\nHost: ${opts.connectHost || host}:${port}\r\n\r\n`)
    })
    let banner = ''
    const onData = (d: Buffer) => {
      banner += d.toString('binary')
      if (!banner.includes('\r\n\r\n')) return
      c.off('data', onData)
      if (!/^HTTP\/1\.[01] 200/.test(banner)) { c.destroy(); return reject(new Error('CONNECT refused')) }
      const t = tls.connect({ socket: c, servername: host, ca: fs.readFileSync(caCertPath()) }, () => {
        const body = opts.body == null ? Buffer.alloc(0) : Buffer.isBuffer(opts.body) ? opts.body : Buffer.from(opts.body)
        const h: Record<string, string> = { host: `${host}:${port}`, 'content-length': String(body.length), ...(opts.headers || {}) }
        t.write(Buffer.concat([Buffer.from(`POST ${opts.path || '/'} HTTP/1.1\r\n`
          + Object.entries(h).map(([k, v]) => `${k}: ${v}`).join('\r\n') + '\r\n\r\n'), body]))
      })
      let out = ''
      t.on('data', d => { out += d.toString('binary') })
      const done = () => resolve({ status: Number((out.match(/^HTTP\/1\.[01] (\d{3})/) || [])[1] || 0), text: out })
      t.on('end', done); t.on('error', done)
      setTimeout(() => { try { t.end() } catch { /* closed */ } }, 900)
    }
    c.on('data', onData)
    c.on('error', reject)
  })
}

// A chunked request, written by hand so the body genuinely arrives in pieces.
function viaChunked(host: string, port: number, path: string, pieces: string[]): Promise<{ status: number }> {
  return new Promise((resolve, reject) => {
    const c = net.connect(PROXY, '127.0.0.1', () => c.write(`CONNECT ${host}:${port} HTTP/1.1\r\n\r\n`))
    let banner = ''
    const onData = (d: Buffer) => {
      banner += d.toString('binary')
      if (!banner.includes('\r\n\r\n')) return
      c.off('data', onData)
      const t = tls.connect({ socket: c, servername: host, ca: fs.readFileSync(caCertPath()) }, async () => {
        t.write(`POST ${path} HTTP/1.1\r\nhost: ${host}:${port}\r\ntransfer-encoding: chunked\r\n\r\n`)
        for (const p of pieces) {
          t.write(`${p.length.toString(16)}\r\n${p}\r\n`)
          await new Promise(r => setTimeout(r, 25))
        }
        t.write('0\r\n\r\n')
      })
      let out = ''
      t.on('data', d => { out += d.toString('binary') })
      const done = () => resolve({ status: Number((out.match(/^HTTP\/1\.[01] (\d{3})/) || [])[1] || 0) })
      t.on('end', done); t.on('error', done)
      setTimeout(() => { try { t.end() } catch { /* closed */ } }, 1500)
    }
    c.on('data', onData)
    c.on('error', reject)
  })
}

async function main() {
  ensureCA()
  // The "other" origin 302s to nowhere useful; the point is what the CLIENT does next.
  await origin(BOUND, BOUND_PORT, (q, r) => {
    if (q.url === '/redirect') { r.writeHead(302, { location: `https://${OTHER}:${OTHER_PORT}/landed` }); r.end(); return true }
    return false
  })
  await origin(OTHER, OTHER_PORT)
  start(PROXY)
  await new Promise(r => setTimeout(r, 350))

  section('host normalization — one host must not be two hosts')
  ok(normalizeHost('API.EXAMPLE.COM') === 'api.example.com', 'uppercase is lowercased')
  ok(normalizeHost('api.example.com.') === 'api.example.com', 'the DNS root trailing dot is stripped')
  ok(normalizeHost('API.Example.Com.') === 'api.example.com', 'both at once')
  ok(normalizeHost('[::1]') === '[::1]', 'IPv6 brackets are preserved — two address families must not compare equal')
  ok(normalizeHost('  api.example.com ') === 'api.example.com', 'surrounding whitespace is ignored')

  const secret = 'sk-ant-api03-' + crypto.randomBytes(32).toString('base64url')
  const token = vault.issue(secret, 'Anthropic API Key', BOUND)

  section('host binding survives spelling')
  const up = await via(BOUND, BOUND_PORT, { path: '/upper', connectHost: BOUND, headers: { authorization: `Bearer ${token}` } })
  ok(up.status === 200 && (seen[`${BOUND}/upper`] || '').includes(secret),
    'a token resolves at its bound host')
  const wrong = await via(OTHER, OTHER_PORT, { path: '/wrong', headers: { authorization: `Bearer ${token}` } })
  ok(wrong.status === 200 && !(seen[`${OTHER}/wrong`] || '').includes(secret) && (seen[`${OTHER}/wrong`] || '').includes(token),
    'and stays inert at any other host')

  section('redirects cannot launder host authorization')
  // The proxy pipes the upstream response through; it does not follow. So the CLIENT re-requests
  // the new host, and that new request is a NEW trip through the boundary. The secret must not
  // ride along.
  const red = await via(BOUND, BOUND_PORT, { path: '/redirect', headers: { authorization: `Bearer ${token}` } })
  ok(red.status === 302, `the redirect is passed through to the client, not followed by the proxy (${red.status})`)
  ok(!(seen[`${OTHER}/landed`] || '').includes(secret),
    'the redirect target never received the resolved secret')
  ok(!/location:.*\n?.*sk-ant/i.test(red.text), 'and the redirect response carries no credential')

  section('chunked / streamed bodies are inspected as one logical request')
  const split = ['sk-ant-', 'api03-', crypto.randomBytes(32).toString('base64url')]
  const chunked = await viaChunked(OTHER, OTHER_PORT, '/chunked', split)
  ok(chunked.status === 403,
    `a credential split across chunk boundaries is still refused (${chunked.status}) — the body is buffered before inspection`)
  ok(!(seen[`${OTHER}/chunked`] || '').includes(split.join('')), 'and the destination received nothing')

  const okChunked = await viaChunked(OTHER, OTHER_PORT, '/chunked-ok', ['hello=', 'world'])
  ok(okChunked.status === 200, `an ordinary chunked body still succeeds (${okChunked.status})`)

  section('failure behaviour — measured, not assumed')
  // eslint-disable-next-line @typescript-eslint/no-var-requires
  const { classify } = require('../lib/status-probe')
  const base = { daemon: true, hooks: true, proxy: true, vault: true, gate: { ok: true, applicable: true } }
  ok(classify({ ...base, caFile: true }).state === 'PROTECTED',
    'a healthy install with the CA present is PROTECTED')
  const noCa = classify({ ...base, caFile: false })
  ok(noCa.state === 'DEGRADED' && /not routed through the egress boundary/.test(noCa.reason),
    'a MISSING CA is DEGRADED and says why — the hook will not route without it, so egress is unmediated')
  ok(classify({ ...base }).state === 'PROTECTED',
    'a daemon that does not report caFile at all is not treated as faulty (upgrade in progress)')
  ok(classify({ ...base, caFile: true, proxy: false }).state === 'DEGRADED',
    'a proxy that is not listening is DEGRADED')

  console.log(`\n${pass}/${pass + fail} passed`)
  process.exit(fail ? 1 : 0)
}

main().catch(e => { console.error(e); process.exit(1) })
