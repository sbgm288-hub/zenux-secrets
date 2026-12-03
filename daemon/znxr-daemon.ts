// Zenux daemon: serves the dashboard + API + WebSocket on :14323 (http) and runs
// the TLS MITM egress proxy on :14322. Reads the shared audit log and the vault;
// broadcasts new events live. /api/status reports the proxy's real running state
// and whether the local CA is actually trusted system-wide (never faked).

import * as http from 'http'
import * as fs from 'fs'
import * as path from 'path'
import * as os from 'os'
import { WebSocketServer, WebSocket } from 'ws'
import { readAll, LOG, ZnxrEvent, append, newEvent } from './lib/audit'
import * as vault from './lib/vault'
import { start as startProxy } from './znxr-proxy'
import { caInstalled, caCertExists } from './lib/ca'
import { isLocalRequest } from './lib/localguard'
import { isForeignPeer } from './lib/peercred'
import { checkGate, GateIntegrity } from './lib/gate-integrity'
import { getInstalledVersion } from './lib/version'
import { createTail, TailClient } from './lib/audit-tail'
import { tokenizedFiles, tokenizedFilesMessage } from './lib/tokenized-files'
import { cloudSyncFromEnv, CloudSync, CloudStatusSnapshot } from './lib/cloud-sync'
// #409: one authority for "am I protected". `zenux status` and the dashboard hero used to
// answer this question with two separately-written rules, and they disagreed — the dashboard's
// was `[daemon, proxy, hooks, ca, vault].every(Boolean)`, which made an untrusted system CA
// (the NORMAL state since auto-egress #45) render a red indicator beside green text. The ladder
// lives in lib/status-probe.ts and is computed here, once, so every surface reads the same
// verdict instead of deriving its own.
import { classify } from './lib/status-probe'

const PORT = Number(process.env.ZNXR_PORT || 14323)
// How many past events a newly-connected dashboard receives. Matches the client's own
// retention cap — sending more is bytes the browser throws away.
const WS_HISTORY = 300
const PROXY_PORT = Number(process.env.ZNXR_PROXY_PORT || 14322)
let proxyUp = false
const DIR = process.env.ZENUX_DIR || path.join(os.homedir(), '.zenux')
// #115/#304: upgrade any pre-AAD vault entries to authenticated metadata at startup, once.
// Ported from the shipped 0.2.4 tree, where it has run on every customer install. Entries that
// fail integrity verification are left EXACTLY as found and counted, never repaired or dropped.
let vaultMigration = { scanned: 0, migrated: 0, skipped: 0, error: null as string | null }
try {
  vaultMigration = { ...vault.migrateLegacyAad(), error: null }
  if (vaultMigration.migrated > 0) {
    console.log(`[znxr] upgraded ${vaultMigration.migrated}/${vaultMigration.scanned} legacy vault entries to authenticated metadata`)
  }
  if (vaultMigration.skipped > 0) {
    console.error(`[znxr] WARNING: ${vaultMigration.skipped} legacy vault entries failed authenticated-metadata migration`)
  }
} catch (error) {
  vaultMigration.error = (error as Error)?.message || 'vault migration failed'
  console.error(`[znxr] vault integrity migration failed: ${vaultMigration.error}`)
}

// Bundled copy (shipped inside the daemon tarball at install time) is preferred;
// fall back to the monorepo build path during local development.
const DASHBOARD = [
  path.resolve(__dirname, 'dashboard-dist'),
  path.resolve(__dirname, '../apps/dashboard/dashboard-dist'),
].find(p => fs.existsSync(p)) || path.resolve(__dirname, 'dashboard-dist')

let cloudSync: CloudSync | null = null
let cloudConfigurationError: string | null = null
try {
  cloudSync = cloudSyncFromEnv()
} catch (error) {
  cloudConfigurationError = (error as Error)?.message || 'cloud configuration is invalid'
  console.error(`[znxr] cloud sync disabled: ${cloudConfigurationError}`)
}

function hookClients(): { claude: boolean; codex: boolean } {
  const has = (file: string): boolean => {
    try {
      const s = JSON.parse(fs.readFileSync(file, 'utf8'))
      return JSON.stringify(s.hooks || {}).includes('znxr-hook')
    } catch { return false }
  }
  return {
    // #472: only user-scope settings.json counts. settings.local.json applies when the
    // project root is $HOME, so treating it as wired reported PROTECTED on a normal project.
    claude: has(path.join(os.homedir(), '.claude', 'settings.json')),
    codex: has(path.join(os.homedir(), '.codex', 'hooks.json')),
  }
}

// #309: is the gate still installed, and is it the one we installed?
//
// Cheap by construction: a stat signature over the four entrypoints is recomputed on every
// call (the dashboard polls every 2s), and the files are only re-hashed when that signature
// changes. Deleting or replacing a binary changes size or mtime, so detection is immediate
// without paying a 2.8MB hash per poll.
//
// Detection, not prevention: a process at the agent's UID can rewrite SHA256SUMS too. See the
// header of lib/gate-integrity.ts. #282 is where this becomes a boundary.
let gateCache: { sig: string; result: GateIntegrity } | null = null
let gateWasOk = true

function gateSignature(): string {
  const names = ['znxr-hook', 'znxr-hook.js', 'znxr-post-hook.js', 'znxr-prompt-hook.js', 'SHA256SUMS']
  return names
    .map(n => {
      try {
        const st = fs.statSync(path.join(__dirname, n))
        return `${n}:${st.size}:${st.mtimeMs}`
      } catch {
        return `${n}:absent`
      }
    })
    .join('|')
}

function gateIntegrity(): GateIntegrity {
  const sig = gateSignature()
  if (!gateCache || gateCache.sig !== sig) {
    gateCache = { sig, result: checkGate(__dirname) }
    // Report the transition, once, so the audit log carries the moment protection stopped
    // being verifiable rather than only the fact that it currently is not.
    if (gateWasOk && !gateCache.result.ok) {
      try {
        append(newEvent({
          event: 'GATE_INTEGRITY_FAILED',
          tool: 'daemon',
          meta: gateCache.result.reason || 'the installed gate no longer matches its manifest',
        }))
      } catch { /* evidence is best-effort; the status flag is the load-bearing part */ }
    }
    gateWasOk = gateCache.result.ok
  }
  return gateCache.result
}

/** Distinguishes a fresh vault from a damaged one — see the comment in baseStatus(). */
function vaultKeyState(): { keyPresent: boolean; entriesWithoutKey: boolean } {
  const keyPresent = fs.existsSync(path.join(DIR, 'vault.key'))
  let entriesWithoutKey = false
  if (!keyPresent) {
    try { entriesWithoutKey = vault.dbHasEntries() } catch { entriesWithoutKey = true }
  }
  return { keyPresent, entriesWithoutKey }
}

function vaultHealthy(): boolean {
  const { keyPresent, entriesWithoutKey } = vaultKeyState()
  if (!keyPresent && entriesWithoutKey) return false      // #308 — stays loud
  return !vaultMigration.error && vaultMigration.skipped === 0
}

function status() {
  const base = baseStatus()
  // Computed from the object every other surface receives, so the verdict can never describe a
  // different machine state than the fields shown next to it.
  return { ...base, protection: classify(base) }
}

function baseStatus() {
  // #196: the user's own processes do not go through the proxy, so a file holding a token
  // 401s with nothing in it that says Zenux. The dashboard is the surface they are already
  // looking at when that happens, so it has to be able to answer "which of my files".
  const broken = tokenizedFiles()
  const installedClients = hookClients()
  const gate = gateIntegrity()
  return {
    daemon: true,
    proxy: proxyUp,        // TLS MITM egress proxy actually listening on :14322
    // #309: `hooks` used to reflect only whether a CONFIG FILE mentioned the hook, so it
    // stayed true after the binary it names was deleted. It now means: a client is wired AND
    // the gate is present and matches the manifest it shipped with.
    hooks: (installedClients.claude || installedClients.codex) && gate.ok,
    hookClients: installedClients,
    gate,
    ca: caInstalled(),     // local CA actually trusted in the system store
    // #380: the hook refuses to inject proxy routing without this file, so its absence means
    // egress is unmediated for every command — a different and more serious thing than the
    // optional system-store install above.
    caFile: caCertExists(),
    // A vault whose legacy entries could not be verified is not simply 'present' (#304).
    //
    // #411: this used to require `vault.key` to EXIST, and the key is created lazily on the
    // first credential — so on a brand-new install, before anything has ever been protected,
    // /api/status reported `vault: false` and `zenux status` printed
    // "DEGRADED — the vault is not readable" to a customer whose install was perfect. Found by
    // the clean-install sandbox; invisible on any machine whose vault.key predates the session.
    //
    // The three states are genuinely different and only two of them are faults:
    //   key absent, db empty    -> FRESH. Nothing has been protected yet. Healthy.
    //   key absent, db has rows -> #308. Every existing ZNXR_ token is permanently
    //                              unresolvable. This must stay loud.
    //   key present             -> normal; still subject to the migration checks below.
    // The only case that newly reports healthy is the first one, so #308 is not weakened.
    vault: vaultHealthy(),
    vaultIntegrity: { ...vaultMigration, ...vaultKeyState() },
    version: getInstalledVersion(__dirname), // #168: what's actually running on this machine
    // #248: `daemon: true` was the whole health story, and it stayed true through a nine-hour
    // outage in which the dashboard received nothing. A health field that cannot distinguish
    // "idle" from "broken" is what let that run unnoticed — so report what the audit watcher
    // has actually DONE, and let the caller decide whether silence is expected.
    watcher: {
      lastPollAt: watcherState.lastPollAt,     // the tail loop is still running at all
      lastEventAt: watcherState.lastEventAt,   // it last saw a new row (null = none since boot)
      eventsBroadcast: watcherState.eventsBroadcast,
      rearms: watcherState.rearms,             // fs.watch re-established (log replaced by rename)
      broadcastErrors: watcherState.broadcastErrors,
      clients: clients.size,
      seen: watcherState.seen,
    },
    tokenizedFiles: broken,
    tokenizedFilesMessage: tokenizedFilesMessage(broken),
    cloud: cloudSync
      ? { ...cloudSync.state }
      : { enabled: false, connected: false, lastSuccessAt: null, lastError: cloudConfigurationError, pending: 0 },
    sessions: [] as unknown[],
  }
}

function vaultView() {
  return vault.list().map(t => ({
    token: t.token, type: t.type, allowedHost: t.allowedHost,
    created: t.created, lastUsed: t.lastUsed, useCount: t.useCount,
    preview: t.preview, secretLength: t.secretLength,
    caughtVia: t.caughtVia, field: t.field, project: t.project,
  }))
}

const MIME: Record<string, string> = {
  '.html': 'text/html', '.js': 'text/javascript', '.css': 'text/css',
  '.json': 'application/json', '.svg': 'image/svg+xml', '.ico': 'image/x-icon',
}

function serveStatic(req: http.IncomingMessage, res: http.ServerResponse): boolean {
  if (!fs.existsSync(DASHBOARD)) return false
  let rel = decodeURIComponent((req.url || '/').split('?')[0])
  if (rel === '/' || rel === '') rel = '/index.html'
  const file = path.join(DASHBOARD, rel)
  if (!file.startsWith(DASHBOARD)) { res.writeHead(403).end(); return true }
  if (fs.existsSync(file) && fs.statSync(file).isFile()) {
    res.writeHead(200, { 'Content-Type': MIME[path.extname(file)] || 'application/octet-stream' })
    res.end(fs.readFileSync(file))
    return true
  }
  // SPA fallback
  const index = path.join(DASHBOARD, 'index.html')
  if (fs.existsSync(index)) {
    res.writeHead(200, { 'Content-Type': 'text/html' })
    res.end(fs.readFileSync(index))
    return true
  }
  return false
}

function json(res: http.ServerResponse, body: unknown, code = 200) {
  // No CORS header: the dashboard is served same-origin by this daemon, so nothing
  // cross-origin should ever read these responses (they carry vault metadata + audit).
  res.writeHead(code, { 'Content-Type': 'application/json' })
  res.end(JSON.stringify(body))
}

function readJson(req: http.IncomingMessage): Promise<any> {
  return new Promise(resolve => {
    let data = ''
    req.on('data', c => { data += c; if (data.length > 1 << 20) req.destroy() }) // 1MB cap
    req.on('end', () => { try { resolve(JSON.parse(data || '{}')) } catch { resolve(null) } })
    req.on('error', () => resolve(null))
  })
}

const server = http.createServer(async (req, res) => {
  // #108: reject another local user's request, same peer check the egress proxy uses (#64).
  // isLocalRequest below only checks Host/Origin headers — which any local process trivially
  // satisfies (curl -H 'Host: localhost'), so on a shared host another uid could read vault
  // metadata/audit and overwrite credentials via /api/vault/rotate. Best-effort (allows when
  // the peer uid can't be determined); same-uid dashboard traffic and the browser path pass.
  if (isForeignPeer(req.socket)) { res.writeHead(403).end('forbidden'); return }
  // Reject anything whose Host/Origin isn't local — kills DNS rebinding and cross-origin
  // reads of the vault/audit from a website the user happens to visit (#71).
  if (!isLocalRequest(req.headers.host, req.headers.origin)) { res.writeHead(403).end('forbidden'); return }
  // Parse base only — never shown to a user. Kept on the loopback literal so a grep for
  // `localhost:` in this file returns nothing, and so it matches the shipped build (#305).
  const url = new URL(req.url || '/', `http://127.0.0.1:${PORT}`)
  const p = url.pathname
  if (p === '/api/status') return json(res, status())
  if (p === '/api/audit') {
    const limit = Number(url.searchParams.get('limit') || 200)
    return json(res, readAll().slice(-limit).reverse())
  }
  if (p === '/api/vault') return json(res, vaultView())
  // #211: rotation is no longer reachable over HTTP, at all.
  //
  // This route used to perform the swap on a bare POST. Its two guards — peer-UID and
  // Host/Origin — exist to stop a DIFFERENT local user and a website the user visits. Neither
  // was designed to stop the agent, and the agent is the threat model: same machine, same uid,
  // and `-H 'Host: localhost'` satisfies the rest. One curl replaced the credential behind any
  // token, unaudited, with no way back to the original. The token in the user's .env did not
  // change and the dashboard still showed a healthy entry, so nothing looked wrong while every
  // resolved request authenticated with a value someone else chose.
  //
  // There is no fix at this layer. Over loopback there is nothing to distinguish the agent
  // from the user, so any nonce the daemon would hand a browser it would hand the agent too.
  // Rotation moved to `zenux rotate`, which gates on a TTY — the one thing a Bash tool call
  // does not have. Refusals are recorded, because an attempt is exactly what you want to see.
  if (p === '/api/vault/rotate') {
    try {
      append(newEvent({
        event: 'ROTATE_REFUSED', tool: 'api', surface: 'cli',
        meta: 'rotation over HTTP is disabled (#211) — an attempt was made',
      }))
    } catch { /* never block on the log */ }
    return json(res, {
      ok: false,
      error: 'Rotation over HTTP is disabled. Run `zenux rotate <token>` in a real terminal.',
      reason: 'Nothing over loopback can tell your agent apart from you, so this route was an unaudited substitution oracle (#211).',
    }, 403)
  }
  if (serveStatic(req, res)) return
  json(res, { error: 'not found' }, 404)
})

// ── WebSocket: send history once, then push each new event ───────────────────
const wss = new WebSocketServer({ server, path: '/ws' })
const clients = new Set<WebSocket>()

wss.on('connection', (ws, req) => {
  // Same foreign-peer guard as the HTTP path (#108): a different local uid must not be able
  // to subscribe to the live audit stream either.
  if (isForeignPeer(req.socket)) { try { ws.close() } catch {} return }
  // Same local-only guard on the live event stream: a rebound/cross-origin page must not
  // subscribe to the audit history (#71).
  if (!isLocalRequest(req.headers.host, req.headers.origin)) { try { ws.close() } catch {} return }
  clients.add(ws)
  // #409: this used to send the ENTIRE audit log — every row since install, 508KB on this
  // machine's 1804-row log — as one frame, on every connect and every reconnect, while the
  // dashboard kept only the newest 300 and dropped the rest. The tail is the only part anyone
  // reads; /api/audit?limit= is still there for anything that wants more.
  try { ws.send(JSON.stringify(readAll().slice(-WS_HISTORY))) } catch { /* ignore */ }
  ws.on('close', () => clients.delete(ws))
  ws.on('error', () => clients.delete(ws))
})

const tail = createTail<ZnxrEvent>({
  readAll,
  clients: clients as unknown as Set<TailClient>,
  open: WebSocket.OPEN,
})
const watcherState = tail.state
const broadcast = (ev: ZnxrEvent) => tail.broadcast(ev)

// The tail loop must never throw out of a timer or a watch callback: an uncaught error there
// either takes the process down or, worse, leaves it up and silent — which is the whole of
// #248. createTail already swallows a failing client and a failing read; this is the floor.
function safePoll(): void {
  try { tail.poll() } catch { watcherState.broadcastErrors++ }
}

// #248: fs.watch binds to the inode, so a log replaced by rename (rotation, or the atomic
// write-then-rename pattern used elsewhere in this repo) leaves the watch attached to a file
// nothing writes to any more. Node reports that as a 'rename' event — re-arm on it, and count
// the re-arms so /api/status can show the watcher is tracking the file it thinks it is.
let watcher: fs.FSWatcher | null = null
function armWatcher(): void {
  try { watcher?.close() } catch { /* already closed */ }
  try {
    watcher = fs.watch(LOG, { persistent: true }, (eventType) => {
      safePoll()
      if (eventType === 'rename') {
        tail.noteRearm()
        setTimeout(armWatcher, 50) // let the replacement land before re-attaching
      }
    })
    watcher.on('error', () => { tail.noteRearm(); setTimeout(armWatcher, 250) })
  } catch { watcher = null /* the interval below is the floor, and it is enough on its own */ }
}

try {
  fs.mkdirSync(DIR, { recursive: true, mode: 0o700 })
  if (!fs.existsSync(LOG)) fs.writeFileSync(LOG, '', { mode: 0o600 })
  armWatcher()
} catch { /* fall back to the interval below */ }
setInterval(safePoll, 1000) // robust fallback regardless of fs.watch support
// Poll once at boot so `lastPollAt` is a real timestamp from the first status call onward.
// Leaving it null until the first tick makes a freshly-started daemon indistinguishable from
// one whose tail loop never ran — the exact ambiguity #248 is about. `seen` is already at the
// file's length here, so this broadcasts nothing.
safePoll()

// Optional outbound cloud sync starts at the end of the existing audit log: enabling it does
// not silently upload historical customer metadata. New rows are retried in order until the
// cloud acknowledges them; an empty heartbeat refreshes real device status every ten seconds.
let cloudCursor = readAll().length
let cloudBusy = false
let lastCloudAttempt = 0
async function safeCloudPoll(): Promise<void> {
  if (!cloudSync || cloudBusy) return
  const all = readAll()
  if (all.length < cloudCursor) cloudCursor = 0 // log rotation/truncation
  const fresh = all.slice(cloudCursor, cloudCursor + 100)
  if (fresh.length === 0 && Date.now() - lastCloudAttempt < 10_000) return
  cloudBusy = true
  lastCloudAttempt = Date.now()
  const installedClients = hookClients()
  const snapshot: CloudStatusSnapshot = {
    daemon: true,
    proxy: proxyUp,
    hooks: installedClients.claude || installedClients.codex,
    ca: caInstalled(),
    vault: vaultHealthy(),
    version: getInstalledVersion(__dirname),
  }
  try {
    if (await cloudSync.push(fresh, snapshot)) cloudCursor += fresh.length
  } catch { /* CloudSync records bounded diagnostics; never affect local protection. */ }
  finally { cloudBusy = false }
}
setInterval(() => { void safeCloudPoll() }, 2000)
void safeCloudPoll()

// #245: entries written before #53 carry a preview that keeps the first TWELVE characters of
// the secret (`AKIAH9TB68KE••••9RNU` — twelve of an AWS key's twenty) in a UI whose whole
// promise is that it never shows you the secret. The preview is derived data, so the correct
// mask is simply recomputed from the plaintext already in the vault. Idempotent, and a no-op
// on any vault written after #53 — so it runs at boot rather than waiting for a CLI nobody
// knows to run. An entry that cannot be decrypted is skipped, never cleared.
try {
  const m = vault.migrateStalePreviews()
  if (m.rewritten || m.skipped) {
    console.log(`[znxr] previews migrated to the #53 mask: ${m.rewritten} rewritten` +
      (m.skipped ? `, ${m.skipped} skipped (entry could not be read)` : ''))
  }
} catch (e) {
  console.error(`[znxr] preview migration skipped: ${(e as Error)?.message ?? e}`)
}

server.listen(PORT, '127.0.0.1', () => {
  console.log(`[znxr] daemon on http://127.0.0.1:${PORT}  (dashboard ${fs.existsSync(DASHBOARD) ? 'served' : 'not built'})`)
})

// Run the egress proxy alongside the daemon. If the port is already taken (e.g. a
// `znxr-launch -- cmd` session brought it up), treat it as running, not an error.
const egress = startProxy(PROXY_PORT)
egress.on('listening', () => { proxyUp = true })
egress.on('error', (e: NodeJS.ErrnoException) => {
  proxyUp = e.code === 'EADDRINUSE'
  if (e.code !== 'EADDRINUSE') console.error('[znxr] egress proxy failed to start:', e.message)
})
