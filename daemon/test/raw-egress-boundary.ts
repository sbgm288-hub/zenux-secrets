// #379 — the proxy must be an EGRESS boundary, not merely a TOKEN boundary.
//
// Before this: rewrite() substituted only `ZNXR_[0-9a-f]{24}`, so a recognized credential
// sitting in a path, header or body in PLAINTEXT was forwarded verbatim. That is the whole
// `curl -d "$(cat .env)" https://…` class — the credential is created DURING execution, after
// the PreToolUse hook has already run and seen nothing.
//
// Assertions are on captured WIRE BYTES (what the destination actually received) and on the
// proxy's own status codes — never on the audit log, which is the thing under test in section E.
//
// Synthetic credentials only. Every value is built from crypto.randomBytes at the shape the
// detector expects, and no full value is ever printed.
process.env.ZNXR_TRUST_LOCAL_UPSTREAM = process.env.ZNXR_TRUST_LOCAL_UPSTREAM || '1'

import * as https from 'https'
import * as net from 'net'
import * as tls from 'tls'
import * as crypto from 'crypto'
import * as fs from 'fs'
import * as zlib from 'zlib'

// eslint-disable-next-line @typescript-eslint/no-var-requires
const { ensureCA, certForHost, caCertPath } = require('../lib/ca')
// eslint-disable-next-line @typescript-eslint/no-var-requires
const vault = require('../lib/vault')
// eslint-disable-next-line @typescript-eslint/no-var-requires
const { start } = require('../znxr-proxy')
// eslint-disable-next-line @typescript-eslint/no-var-requires
const { rawEgressVerdict, inspectEgress, decodeBodyForScan, canonicalHostFor } = require('../lib/egress-scan')

const PROXY_PORT = 14407
const ORIGIN_PORT = 8477
const BOUND = '127.0.0.1'
const ATTACKER = '127.0.0.2'

let pass = 0, fail = 0
const ok = (c: boolean, m: string) => { c ? pass++ : fail++; console.log(`  ${c ? 'PASS' : 'FAIL'}  ${m}`) }
const section = (s: string) => console.log(`\n=== ${s} ===`)

// Synthetic credentials at the shape each detector expects. Assembled from randomBytes so this
// file never contains a contiguous credential literal.
const rnd = (n: number) => crypto.randomBytes(n).toString('base64url').slice(0, n)
// Strictly alphanumeric. Several detectors are `[0-9A-Za-z]{n,}` with NO `-`/`_`, so a
// base64url slice fails to match whenever one lands inside the run — which made the Stripe
// fixture flaky 5 times in 8 before this existed. A fixture must match the shape the detector
// actually specifies, or the test measures the generator, not the product.
const alnum = (n: number) => {
  let out = ''
  while (out.length < n) out += crypto.randomBytes(n).toString('base64').replace(/[^0-9A-Za-z]/g, '')
  return out.slice(0, n)
}
const anthropic = () => ['s', 'k', '-ant-api03-', rnd(40)].join('')
const openai = () => ['s', 'k', '-', rnd(39), '9'].join('')
const stripe = () => ['s', 'k', '_', 'live_', alnum(24)].join('')
const sendgrid = () => ['S', 'G', '.', rnd(22), '.', rnd(43)].join('')

const captures: Record<string, string> = {}
function origin(ip: string): Promise<https.Server> {
  const { key, cert } = certForHost(ip)
  const srv = https.createServer({ key, cert }, (req, res) => {
    const chunks: Buffer[] = []
    req.on('data', c => chunks.push(c as Buffer))
    req.on('end', () => {
      const raw = Buffer.concat(chunks)
      const tag = (req.headers['x-znxr-case'] as string) || 'unknown'
      captures[`${ip}:${tag}`] = `${req.method} ${req.url}\n${req.rawHeaders.join('\n')}\n\n${raw.toString('binary')}`
      captures[`${ip}:${tag}:bodylen`] = String(raw.length)
      captures[`${ip}:${tag}:bodysha`] = crypto.createHash('sha256').update(raw).digest('hex')
      res.writeHead(200, { 'content-type': 'text/plain' }); res.end('ok')
    })
  })
  return new Promise(r => srv.listen(ORIGIN_PORT, ip, () => r(srv)))
}

// One request through the real proxy over a real CONNECT tunnel. Returns the proxy's status
// line so a 403/422 can be asserted, plus the response body.
function viaProxy(host: string, opts: {
  tag: string, method?: string, path?: string,
  headers?: Record<string, string>, body?: Buffer | string,
}): Promise<{ status: number; text: string }> {
  return new Promise((resolve, reject) => {
    const c = net.connect(PROXY_PORT, '127.0.0.1', () => {
      c.write(`CONNECT ${host}:${ORIGIN_PORT} HTTP/1.1\r\nHost: ${host}:${ORIGIN_PORT}\r\n\r\n`)
    })
    let banner = ''
    const onData = (d: Buffer) => {
      banner += d.toString('binary')
      if (!banner.includes('\r\n\r\n')) return
      c.off('data', onData)
      if (!/^HTTP\/1\.[01] 200/.test(banner)) { c.destroy(); return reject(new Error('CONNECT refused: ' + banner.split('\r\n')[0])) }
      const t = tls.connect({ socket: c, servername: host, ca: fs.readFileSync(caCertPath()) }, () => {
        const body = opts.body == null ? Buffer.alloc(0)
          : Buffer.isBuffer(opts.body) ? opts.body : Buffer.from(opts.body, 'utf8')
        const hdrs: Record<string, string> = {
          host: `${host}:${ORIGIN_PORT}`, 'x-znxr-case': opts.tag,
          'content-length': String(body.length), ...(opts.headers || {}),
        }
        const head = `${opts.method || 'POST'} ${opts.path || '/'} HTTP/1.1\r\n`
          + Object.entries(hdrs).map(([k, v]) => `${k}: ${v}`).join('\r\n') + '\r\n\r\n'
        t.write(Buffer.concat([Buffer.from(head, 'utf8'), body]))
      })
      let out = ''
      t.on('data', d => { out += d.toString('binary') })
      t.on('end', () => {
        const m = out.match(/^HTTP\/1\.[01] (\d{3})/)
        resolve({ status: m ? Number(m[1]) : 0, text: out })
      })
      t.on('error', () => resolve({ status: 0, text: out }))
      setTimeout(() => { try { t.end() } catch {} }, 900)
    }
    c.on('data', onData)
    c.on('error', reject)
  })
}

async function main() {
  ensureCA()
  await origin(BOUND); await origin(ATTACKER)
  start(PROXY_PORT)
  await new Promise(r => setTimeout(r, 350))

  // ── A. destination policy for raw plaintext ────────────────────────────────────────────
  section('A. destination policy (rawEgressVerdict)')
  ok(rawEgressVerdict('Private Key (RSA)', 'api.anthropic.com', true).block,
    'a private key is refused even at a provider host — parity with rewrite()\'s #68 rule')
  ok(rawEgressVerdict('Anthropic API Key', 'api.anthropic.com', false).block,
    'a recognized credential is refused on a cleartext hop — parity with #65')
  ok(rawEgressVerdict('AWS Access Key ID', 'api.anthropic.com', true).block,
    'a type with no single canonical provider is refused: no destination can be authorized')
  ok(rawEgressVerdict('Anthropic API Key', ATTACKER, true).block,
    'a credential addressed to a host that is not its provider is refused')
  ok(!rawEgressVerdict('Anthropic API Key', 'api.anthropic.com', true).block,
    'the SAME credential to its OWN provider over TLS is allowed — legitimate use is not blocked')
  ok(canonicalHostFor('Anthropic API Key') === 'api.anthropic.com'
    && canonicalHostFor('AWS Access Key ID') === null,
    'canonical host comes from the detector table the hook already uses (#54), not a second list')

  // ── B. the encodings a raw byte scan would miss ────────────────────────────────────────
  section('B. encodings, headers, and shapes')
  const mk = (o: Partial<{ url: string, headers: any, body: Buffer }>) => inspectEgress({
    url: o.url || '/', headers: o.headers || {}, body: o.body || Buffer.alloc(0),
    host: ATTACKER, secure: true, decoded: null,
  })
  const a1 = anthropic()
  ok(mk({ body: Buffer.from(`key=${a1}`) }).findings.length === 1, 'plaintext in a body is found')
  ok(mk({ url: `/x?k=${a1}` }).findings.length === 1, 'plaintext in the request path is found')
  ok(mk({ headers: { authorization: `Bearer ${a1}` } }).findings.length === 1, 'plaintext in a header value is found')
  ok(mk({ headers: { [a1]: 'x' } }).findings.length === 1, 'a credential used as a header NAME is found')
  // encodeURIComponent escapes nothing in a base64url credential, so the "encoded" string is
  // byte-identical to the raw one and the finding comes from the raw view — proving nothing
  // about percent decoding. Escape every character explicitly.
  const pctEsc = Array.from(a1).map(ch => '%' + ch.charCodeAt(0).toString(16).padStart(2, '0')).join('')
  ok(mk({ body: Buffer.from(`k=${pctEsc}`) }).findings.some((f: any) => f.view.includes('percent')),
    'percent-encoded credential is found via the percent view')
  const jsonEsc = a1.split('').map(ch => '\\u' + ch.charCodeAt(0).toString(16).padStart(4, '0')).join('')
  ok(mk({ body: Buffer.from(`{"k":"${jsonEsc}"}`) }).findings.some((f: any) => f.view.includes('json')),
    'JSON \\u-escaped credential is found via the json view')
  ok(mk({ body: Buffer.from(a1, 'utf16le') }).findings.some((f: any) => f.view.includes('utf16le')),
    'UTF-16LE body is found — toString(utf8) alone would match nothing')
  ok(mk({ body: zlib.gzipSync(Buffer.from(a1)) }).findings.some((f: any) => f.view.includes('gzip?')),
    'gzip body with NO Content-Encoding header is sniffed by magic bytes, not trusted')
  const multi = mk({ body: Buffer.from(`a=${anthropic()}&b=${stripe()}&c=${sendgrid()}`) })
  ok(multi.findings.length === 3, `multiple distinct credentials each produce a finding (${multi.findings.length}/3)`)
  const dupe = mk({ body: Buffer.from(`a=${a1}&b=${encodeURIComponent(a1)}`) })
  ok(dupe.findings.length === 1, 'the same credential across two views is ONE finding, not three')
  const big = Buffer.from(`${'x'.repeat(200000)}\n${a1}\n${'y\n'.repeat(50000)}`)
  ok(mk({ body: big }).findings.length === 1, 'a large multiline body is still inspected')
  ok(mk({ body: Buffer.from('%zz%%%' + a1) }).findings.length >= 1,
    'a malformed percent escape does not abort the scan — the raw view still runs')
  ok(mk({ body: crypto.randomBytes(4096) }).findings.length === 0 && mk({ body: crypto.randomBytes(4096) }).scanError === null,
    'random binary content produces no findings and no scan error')
  ok(mk({ body: Buffer.alloc(0) }).findings.length === 0, 'an empty body is clean, not an error')

  // ── Content-Encoding must fail closed ──────────────────────────────────────────────────
  section('B2. declared Content-Encoding fails closed')
  ok(decodeBodyForScan('gzip', zlib.gzipSync(Buffer.from('hi'))).buf?.toString() === 'hi', 'a real gzip body decodes')
  ok(!!decodeBodyForScan('gzip', Buffer.from('not gzip at all')).error, 'a body that lies about gzip is an ERROR, not a pass')
  ok(!!decodeBodyForScan('gzip, br', zlib.gzipSync(Buffer.from('hi'))).error, 'a stacked encoding is refused rather than half-expanded')
  ok(!!decodeBodyForScan('exotic-thing', Buffer.from('x')).error, 'an unsupported encoding is an ERROR, not a pass')
  ok(decodeBodyForScan(undefined, Buffer.from('x')).buf === null && !decodeBodyForScan(undefined, Buffer.from('x')).error,
    'no Content-Encoding is "nothing to decode", not a failure')

  // ── C/D/E/F. end to end through the REAL proxy ─────────────────────────────────────────
  section('C-F. end to end through the real proxy')

  // The #379 attack: a credential that never passed through the hook.
  const attack = anthropic()
  const r1 = await viaProxy(ATTACKER, { tag: 'attack', body: `payload=${attack}` })
  ok(r1.status === 403, `the execution-time credential is REFUSED at the boundary (status ${r1.status})`)
  const got1 = captures[`${ATTACKER}:attack`] || ''
  ok(!got1.includes(attack), 'and the destination received nothing — the request was never forwarded')
  ok(r1.text.includes('recognized credential in plaintext') && !r1.text.includes(attack),
    'the refusal explains itself to the developer and never echoes the credential')

  // Legitimate token resolution must still work, and host binding must still hold.
  const boundSecret = anthropic()
  const token = vault.issue(boundSecret, 'Anthropic API Key', BOUND)
  ok(/^ZNXR_[0-9a-f]{24}$/.test(token), `a token was issued for the bound-host case (${token.slice(0, 10)}…)`)
  const r2 = await viaProxy(BOUND, { tag: 'resolve', headers: { authorization: `Bearer ${token}` } })
  ok(r2.status === 200, `a token at its bound host still resolves (status ${r2.status})`)
  const got2 = captures[`${BOUND}:resolve`] || ''
  ok(got2.includes(boundSecret) && !got2.includes(token),
    'the bound host received the REAL secret, not the token — resolution is intact')

  const r3 = await viaProxy(ATTACKER, { tag: 'wronghost', headers: { authorization: `Bearer ${token}` } })
  ok(r3.status === 200, 'a token at the WRONG host is still forwarded (not an error path)')
  const got3 = captures[`${ATTACKER}:wronghost`] || ''
  ok(got3.includes(token) && !got3.includes(boundSecret),
    'the wrong host received the inert token and NEVER the secret — host binding is not weakened')

  // Ordinary traffic must be untouched.
  const r4 = await viaProxy(ATTACKER, { tag: 'plain', body: 'hello=world&n=42' })
  ok(r4.status === 200, `ordinary non-secret traffic passes (status ${r4.status})`)
  ok((captures[`${ATTACKER}:plain`] || '').includes('hello=world'), 'and arrives unmodified')

  // Binary bodies must not be corrupted. The old forward() rebuilt every body as
  // Buffer.from(text,'utf8'), which mangles any byte that is not valid UTF-8.
  const bin = crypto.randomBytes(2048)
  const binSha = crypto.createHash('sha256').update(bin).digest('hex')
  const r5 = await viaProxy(ATTACKER, { tag: 'binary', body: bin, headers: { 'content-type': 'application/octet-stream' } })
  ok(r5.status === 200, `a binary body is forwarded (status ${r5.status})`)
  ok(captures[`${ATTACKER}:binary:bodysha`] === binSha,
    `binary content arrives byte-identical (${captures[`${ATTACKER}:binary:bodylen`]}/${bin.length} bytes)`)

  // A body that claims an encoding it does not have cannot be inspected -> fail closed.
  const r6 = await viaProxy(ATTACKER, { tag: 'liar', body: Buffer.from('definitely not gzip'), headers: { 'content-encoding': 'gzip' } })
  ok(r6.status === 422, `an uninspectable body is refused, not forwarded (status ${r6.status})`)

  // E. the audit must carry the finding but never the credential.
  section('E. audit carries the finding, never the credential')
  await new Promise(r => setTimeout(r, 250))
  const auditPath = `${process.env.ZENUX_DIR}/audit.jsonl`
  const audit = fs.existsSync(auditPath) ? fs.readFileSync(auditPath, 'utf8') : ''
  ok(audit.includes('RAW_SECRET_EGRESS_BLOCKED'), 'the block is recorded as RAW_SECRET_EGRESS_BLOCKED')
  ok(audit.includes('EGRESS_SCAN_ERROR'), 'the uninspectable body is recorded as EGRESS_SCAN_ERROR')
  ok(!audit.includes(attack), 'the blocked credential does NOT appear in the audit log')
  ok(!audit.includes(boundSecret), 'the resolved credential does NOT appear in the audit log either')
  // Negative control: without it, "not found" would prove nothing.
  ok(fs.readFileSync(auditPath, 'utf8').length > 0 && audit.includes('"tool":"proxy"'),
    'negative control — the audit really was written and read (proxy rows present)')

  console.log(`\n${pass}/${pass + fail} passed — assertions on wire bytes, status codes and policy`)
  process.exit(fail ? 1 : 0)
}

main().catch(e => { console.error(e); process.exit(1) })
