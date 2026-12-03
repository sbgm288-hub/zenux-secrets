// Audit safety for every event the egress boundary writes (#379/#380).
//
// The audit is the product's evidence surface: it must be useful enough to act on and must
// never become an exfiltration sink of its own. `~/.zenux/audit.jsonl` is 0600, but "0600" is a
// permission, not a redaction — a credential written there is still a credential on disk, and
// the support bundle copies it.
//
// Synthetic credentials only, built at call time.
import * as crypto from 'crypto'
import * as fs from 'fs'
import * as os from 'os'
import * as path from 'path'

process.env.ZENUX_DIR = process.env.ZENUX_DIR || fs.mkdtempSync(path.join(os.tmpdir(), 'znxr-audit-'))

// eslint-disable-next-line @typescript-eslint/no-var-requires
const { inspectEgress, refusalMessage } = require('../lib/egress-scan')
// eslint-disable-next-line @typescript-eslint/no-var-requires
const { maskSecret } = require('../lib/patterns')

let pass = 0, fail = 0
const ok = (c: boolean, m: string) => { c ? pass++ : fail++; console.log(`${c ? 'PASS' : 'FAIL'}  ${m}`) }

const secret = 'sk-ant-api03-' + crypto.randomBytes(32).toString('base64url')
const inUrl = 'https://user:' + secret + '@api.example.com/v1'

const findings = inspectEgress({
  url: `/v1?key=${secret}`,
  headers: { authorization: `Bearer ${secret}`, 'x-forwarded-for': '10.0.0.1' },
  body: Buffer.from(`payload=${secret}&target=${encodeURIComponent(inUrl)}`),
  host: '127.0.0.2', secure: true, decoded: null,
}).findings

ok(findings.length > 0, `the scan produced findings to inspect (${findings.length})`)
const blob = JSON.stringify(findings)

ok(!blob.includes(secret), 'no finding carries the credential')
ok(!blob.includes(secret.slice(0, 24)), 'nor a long enough prefix to be useful')
ok(!blob.includes(secret.slice(-24)), 'nor a long enough suffix')
ok(findings.every((f: any) => f.preview === maskSecret(f.preview.replace(/[•.]/g, '') ) || /[•.]{3,}/.test(f.preview)),
  'every preview is masked, not a raw value')
ok(findings.every((f: any) => typeof f.secretLength === 'number'),
  'length is a separate field, so it is never inferred from the preview width')

// A credential embedded in a URL must not survive in the destination metadata either.
ok(!blob.includes('user:' + secret), 'a credential embedded in a URL is not echoed in the finding')

// Useful, not just safe.
ok(findings.every((f: any) => f.type && f.where && f.view && f.reason),
  'each finding names the type, where it was found, which decoding exposed it, and why it was refused')
const reasons = new Set(findings.map((f: any) => f.reason))
ok(reasons.size >= 1 && [...reasons].every(r => typeof r === 'string' && (r as string).length > 20),
  'the reason is a sentence a developer can act on, not a code')

// The refusal that goes back over the WIRE is stricter still: it must not even carry the
// preview, because a remote error handler could log it.
const msg = refusalMessage(findings, 'api.example.com')
ok(!msg.includes(secret), 'the client-facing refusal carries no credential')
for (const f of findings) {
  ok(!msg.includes(f.preview), 'the client-facing refusal carries no preview either — that is for the 0600 audit only')
  break
}
ok(/recognized credential in plaintext/.test(msg) && /api\.example\.com/.test(msg),
  'but it does name the destination and the reason, so the developer can fix the call')

console.log(`\n${pass}/${pass + fail} passed`)
process.exit(fail ? 1 : 0)
