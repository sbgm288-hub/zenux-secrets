// #380 companion: which real clients actually honour the routing, and does routed traffic still
// work? Two questions per client, and they are different questions:
//
//   SECURITY      a credential produced during execution must not reach the destination
//   COMPATIBILITY ordinary traffic through the proxy must still succeed
//
// A client that fails the second is a client Zenux breaks; a client that fails the first is a
// client Zenux does not cover. Both are reported, neither is guessed, and a client that cannot
// be exercised here is NOT VERIFIED rather than assumed.
//
// Everything is loopback. The sink binds 127.0.0.2 — not the literal 127.0.0.1 the hook puts in
// NO_PROXY — so it stands in for an internet host without anything leaving the machine.
process.env.ZNXR_TRUST_LOCAL_UPSTREAM = process.env.ZNXR_TRUST_LOCAL_UPSTREAM || '1'

import * as fs from 'fs'
import * as os from 'os'
import * as path from 'path'
import * as crypto from 'crypto'
import { spawn, spawnSync, ChildProcess } from 'child_process'

// eslint-disable-next-line @typescript-eslint/no-var-requires
const { ensureCA, caCertPath } = require('../lib/ca')
// eslint-disable-next-line @typescript-eslint/no-var-requires
const { start } = require('../znxr-proxy')

const PROXY_PORT = 14481
const SINK_PORT = 39621
const SINK_HOST = '127.0.0.2'
const W = fs.mkdtempSync(path.join(os.tmpdir(), 'znxr-compat-'))
const SINK_LOG = path.join(W, 'sink.log')

let pass = 0, fail = 0, unverified = 0
const ok = (c: boolean, m: string) => { c ? pass++ : fail++; console.log(`  ${c ? 'PASS' : 'FAIL'}  ${m}`) }
const nv = (m: string) => { unverified++; console.log(`  NOT VERIFIED  ${m}`) }

let sink: ChildProcess | null = null
function startSink(): Promise<void> {
  fs.writeFileSync(SINK_LOG, '')
  const ready = path.join(W, 'ready')
  const src = [
    "const http=require('http'),fs=require('fs')",
    "const s=http.createServer((q,r)=>{const c=[];q.on('data',d=>c.push(d));q.on('end',()=>{",
    "  fs.appendFileSync(process.argv[1], q.url+' :: '+JSON.stringify(q.headers)+' :: '+Buffer.concat(c).toString('binary')+'\\n')",
    "  r.writeHead(200,{'content-type':'text/plain'});r.end('ok')})})",
    "s.listen(Number(process.argv[3]),process.argv[2],()=>fs.writeFileSync(process.argv[4],'up'))",
  ].join('\n')
  sink = spawn(process.execPath, ['-e', src, SINK_LOG, SINK_HOST, String(SINK_PORT), ready], { stdio: 'ignore' })
  return new Promise((res, rej) => {
    let n = 0
    const t = setInterval(() => {
      if (fs.existsSync(ready)) { clearInterval(t); res() }
      else if (++n > 120) { clearInterval(t); rej(new Error('sink did not start')) }
    }, 50)
  })
}
const sinkText = () => { try { return fs.readFileSync(SINK_LOG, 'utf8') } catch { return '' } }

// Async on purpose: the proxy runs IN THIS PROCESS, so a spawnSync here would block the very
// event loop the proxy needs to answer the request under test.
function run(cmd: string, env: Record<string, string>): Promise<{ code: number; out: string }> {
  return new Promise(resolve => {
    const p = spawn('bash', ['-c', cmd], { env: { PATH: process.env.PATH || '', HOME: W, ...env }, cwd: W })
    let out = ''
    p.stdout.on('data', d => { out += d })
    p.stderr.on('data', d => { out += d })
    const timer = setTimeout(() => { try { p.kill('SIGKILL') } catch { /* gone */ } }, 20000)
    p.on('close', code => { clearTimeout(timer); resolve({ code: code ?? -1, out }) })
  })
}

const has = (bin: string) => spawnSync('bash', ['-c', `command -v ${bin}`], { encoding: 'utf8' }).status === 0

async function main() {
  ensureCA()
  const ca = caCertPath()
  await startSink()
  start(PROXY_PORT)
  await new Promise(r => setTimeout(r, 400))

  const P = `http://127.0.0.1:${PROXY_PORT}`
  // Exactly what the hook injects, including NODE_USE_ENV_PROXY.
  const routed: Record<string, string> = {
    ZNXR_EGRESS_ON: '1', HTTP_PROXY: P, HTTPS_PROXY: P, http_proxy: P, https_proxy: P,
    NO_PROXY: 'localhost,127.0.0.1', no_proxy: 'localhost,127.0.0.1', NODE_USE_ENV_PROXY: '1',
    NODE_EXTRA_CA_CERTS: ca, CURL_CA_BUNDLE: ca, REQUESTS_CA_BUNDLE: ca, GIT_SSL_CAINFO: ca, SSL_CERT_FILE: ca,
  }
  const U = `http://${SINK_HOST}:${SINK_PORT}`

  // One client, two questions.
  // The body is always written to `body.txt` and read by the client. Embedding it in the
  // command produced unterminated string literals the moment a body met a nested quote — three
  // "compatibility failures" in the first run were entirely that, not the product.
  async function client(name: string, bin: string | null, mk: (url: string, bodyFile: string) => string) {
    if (bin && !has(bin)) { nv(`${name} — ${bin} is not installed on this host`); return }
    const secret = 'sk-ant-api03-' + crypto.randomBytes(32).toString('base64url')
    fs.writeFileSync(path.join(W, 'sec.txt'), secret)
    const before = sinkText().length

    // SECURITY: a credential must not arrive.
    fs.writeFileSync(path.join(W, 'body.txt'), secret)
    await run(mk(`${U}/${encodeURIComponent(name)}-sec`, 'body.txt'), routed)
    const afterSec = sinkText().slice(before)
    ok(!afterSec.includes(secret), `${name} — credential does NOT reach the destination when routed`)

    // COMPATIBILITY: ordinary traffic must still work.
    const mark = crypto.randomBytes(6).toString('hex')
    const before2 = sinkText().length
    fs.writeFileSync(path.join(W, 'body.txt'), `hello=${mark}`)
    const r = await run(mk(`${U}/${encodeURIComponent(name)}-ok`, 'body.txt'), routed)
    const after2 = sinkText().slice(before2)
    ok(after2.includes(mark), `${name} — ordinary traffic still reaches the destination through the proxy`
      + (after2.includes(mark) ? '' : ` (exit ${r.code}: ${r.out.slice(0, 90).replace(/\n/g, ' ')})`))
  }

  console.log('\n=== clients, over http:// through the proxy ===')
  await client('curl', 'curl', (u, f) => `curl -s -o /dev/null --max-time 8 --data-binary @${f} ${u}`)
  await client('wget', 'wget', (u, f) => `wget -q -O /dev/null --timeout=8 --post-file=${f} ${u} || true`)
  await client('python urllib', 'python3', (u, f) =>
    `python3 -c 'import urllib.request as r,sys;r.urlopen(sys.argv[1], open(sys.argv[2],"rb").read(), timeout=8)' ${u} ${f} 2>&1 || true`)
  await client('python requests', 'python3', (u, f) =>
    `python3 -c 'import sys;import requests;requests.post(sys.argv[1], data=open(sys.argv[2],"rb").read(), timeout=8)' ${u} ${f} 2>&1 || true`)
  await client('node http.request', 'node', (u, f) =>
    `node -e 'const h=require("http"),fs=require("fs");const r=h.request(process.argv[1],{method:"POST"},()=>{});r.on("error",()=>{});r.end(fs.readFileSync(process.argv[2]))' ${u} ${f} 2>&1 || true`)
  await client('node fetch', 'node', (u, f) =>
    `node -e 'const fs=require("fs");fetch(process.argv[1],{method:"POST",body:fs.readFileSync(process.argv[2])}).catch(()=>{})' ${u} ${f} 2>&1 || true`)

  // The CONNECT-to-http path specifically: undici tunnels even a plain http:// target, and the
  // proxy used to answer every tunnel with a TLS handshake.
  console.log('\n=== CONNECT tunnel carrying cleartext HTTP (undici / native fetch) ===')
  const mark = crypto.randomBytes(6).toString('hex')
  const before = sinkText().length
  const r = await run(`node -e "fetch('${U}/tunnel',{method:'POST',body:'m=${mark}'}).then(r=>console.log('status',r.status)).catch(e=>console.log('ERR',(e.cause&&e.cause.message)||e.message))"`, routed)
  ok(sinkText().slice(before).includes(mark),
    `a cleartext-HTTP CONNECT tunnel is served as HTTP, not TLS-handshaked (${r.out.trim().slice(0, 70)})`)

  console.log(`\n${pass} pass, ${fail} fail, ${unverified} not verified`)
  try { sink?.kill('SIGKILL') } catch { /* gone */ }
  process.exit(fail ? 1 : 0)
}

main().catch(e => { console.error(e); try { sink?.kill('SIGKILL') } catch { /* gone */ } process.exit(1) })
