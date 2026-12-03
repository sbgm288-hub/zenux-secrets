import { cloudSyncFromEnv } from '../lib/cloud-sync'
import { ZnxrEvent } from '../lib/audit'

let pass = 0, fail = 0
function check(ok: boolean, label: string) {
  console.log(`${ok ? 'PASS' : 'FAIL'}  ${label}`)
  ok ? pass++ : fail++
}
function throws(fn: () => unknown, label: string) {
  try { fn(); check(false, label) } catch { check(true, label) }
}

const token = 'c'.repeat(48)
check(cloudSyncFromEnv({}, async () => new Response()) === null,
  'cloud sync is disabled when no cloud configuration is present')
throws(() => cloudSyncFromEnv({ ZENUX_CLOUD_URL: 'https://dashboard.example', ZENUX_CLOUD_TOKEN: token }),
  'partial cloud configuration is refused')
throws(() => cloudSyncFromEnv({
  ZENUX_CLOUD_URL: 'http://dashboard.example', ZENUX_CLOUD_TOKEN: token, ZENUX_CLOUD_DEVICE: 'device-1',
}), 'non-TLS cloud endpoints are refused')

const requests: { input: string; init: RequestInit }[] = []
const sync = cloudSyncFromEnv({
  ZENUX_CLOUD_URL: 'https://dashboard.example/base',
  ZENUX_CLOUD_TOKEN: token,
  ZENUX_CLOUD_DEVICE: 'device-1',
}, async (input, init) => {
  requests.push({ input, init })
  return new Response(JSON.stringify({ accepted: 1 }), { status: 202 })
})!

const rawSecret = ['sk-ant', '-api03-', 'cloud-sync-must-never-send-this'].join('') // assembled so the literal is not key-shaped in source
const event: ZnxrEvent = {
  id: 'local-audit-id',
  ts: new Date().toISOString(),
  event: 'INTERCEPTED',
  tool: 'Write',
  secretType: 'Anthropic API Key',
  token: 'ZNXR_0123456789abcdef01234567',
  preview: 'sk-a••••this',
  secretLength: rawSecret.length,
  field: 'content',
  host: 'API.ANTHROPIC.COM',
  meta: `metadata ${rawSecret}`,
  project: 'customer-project',
  session: 'customer-session',
  targetPath: '/customer/private/.env',
}

async function run() {
  const ok = await sync.push([event], { daemon: true, proxy: true, hooks: true, ca: true, vault: true })
  check(ok && sync.state.connected, 'an acknowledged cloud batch updates real connection state')
  check(requests[0].input === 'https://dashboard.example/api/ingest', 'ingestion path is fixed by the client')
  const body = String(requests[0].init.body)
  check(!body.includes(rawSecret), 'plaintext from metadata is never uploaded')
  check(!body.includes(event.token!), 'raw ZNXR token is never uploaded')
  check(!body.includes(event.id), 'local audit identifier is pseudonymized')
  check(!body.includes('customer-project') && !body.includes('customer-session') && !body.includes('/customer/private'),
    'project, session, and target path remain local')
  check(!body.includes(event.preview!), 'masked previews remain local')
  check(/ZNXR_REF_[a-f0-9]{24}/.test(body), 'cloud receives only a tenant-keyed token reference')
  check(body.includes('api.anthropic.com'), 'explicit destination host survives as bounded security metadata')
  console.log(`\n${pass}/${pass + fail} passed`)
  process.exit(fail === 0 ? 0 : 1)
}

run().catch(error => { console.error(error); process.exit(1) })
