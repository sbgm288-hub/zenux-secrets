// Zenux connector — run by the installer after the bundle is extracted to
// ~/.zenux/bin. Wires Claude Code and Codex lifecycle hooks (preserving any hooks
// you already have, idempotent), installs an autostart unit so the
// daemon survives reboot/logout, launches it, and verifies it actually answers
// before declaring success. Pure Node, no dependencies — all install logic lives
// here, not in shell.

import * as fs from 'fs'
import * as path from 'path'
import * as os from 'os'
import * as http from 'http'
import { spawn, spawnSync } from 'child_process'
import { randomBytes } from 'crypto'
import { stopRecordedDaemon } from './lib/daemon-pid'
import { PRE_MATCHER, POST_MATCHER } from './lib/hook-matchers'
import { detectWiring, doubleWiringMessage } from './lib/wiring'
import { ensureCA } from './lib/ca'
import { getInstalledVersion } from './lib/version'

const HOME = os.homedir()
const BIN = __dirname // ~/.zenux/bin (where the bundle was extracted)
const ZENUX_DIR = process.env.ZENUX_DIR || path.join(HOME, '.zenux')
// #472: user scope, not settings.local.json. Claude Code treats `.claude/settings.local.json`
// as the local settings of the project that directory belongs to, so a file at
// ~/.claude/settings.local.json applies only when the project root is $HOME. settings.json
// in the same directory applies to every project.
const SETTINGS = path.join(HOME, '.claude', 'settings.json')
// Installs before this fix wrote here. Strip Zenux entries on every connect so both files
// cannot fire (#242) and a home-directory session is not the only one protected.
const LEGACY_SETTINGS = path.join(HOME, '.claude', 'settings.local.json')
const CODEX_HOOKS = path.join(HOME, '.codex', 'hooks.json')
const PORT = Number(process.env.ZNXR_PORT || 14323)
const PROXY_PORT = Number(process.env.ZNXR_PROXY_PORT || 14322)
const DAEMON_JS = path.join(BIN, 'znxr-daemon.js')
const NODE = process.execPath

// Hook commands are interpreted by a shell. Single-quote every local path so a legitimate
// home directory containing spaces or shell metacharacters cannot break or inject a command.
const shQuote = (s: string): string => `'${s.replace(/'/g, `'\\''`)}'`
const nodeHook = (file: string, client = ''): string =>
  `${client ? `env ZNXR_HOOK_CLIENT=${client} ` : ''}${shQuote(NODE)} ${shQuote(path.join(BIN, file))}`

const POST_CMD = nodeHook('znxr-post-hook.js')
// #194: Node, not Go. The Go binary exists because PreToolUse fires on every tool call, where
// 108ms of Node startup is a real tax. This fires once per user message with a 30s budget, so
// one implementation is worth more than the milliseconds — a second copy of the detector is
// how #122's runtime drift happened.
const PROMPT_CMD = nodeHook('znxr-prompt-hook.js')

// The PreToolUse command. Prefer the native Go hook (single static binary — no Node runtime,
// ~50x faster startup) but ONLY after it self-checks: feed it a fresh canary and confirm it
// tokenizes. If the platform binary is missing, non-executable, or fails the check, fall back
// to the Node hook so the gate is NEVER silently disabled. This is the safe half of the cutover.
function selectPreCmd(): string {
  const nodeCmd = nodeHook('znxr-hook.js')
  const goos = process.platform === 'darwin' ? 'darwin' : process.platform === 'linux' ? 'linux' : ''
  const goarch = process.arch === 'x64' ? 'amd64' : process.arch === 'arm64' ? 'arm64' : ''
  if (!goos || !goarch) return nodeCmd
  const bin = path.join(BIN, `znxr-hook-${goos}-${goarch}`)
  if (!fs.existsSync(bin)) return nodeCmd
  const tmp = path.join(os.tmpdir(), `znxr-selfcheck-${process.pid}`)
  try {
    fs.chmodSync(bin, 0o755)
    const canary = 'sk-ant-api03-' + randomBytes(20).toString('hex')
    const r = spawnSync(bin, [], {
      input: JSON.stringify({ tool_name: 'Write', tool_input: { content: 'K=' + canary } }),
      encoding: 'utf8', env: { ...process.env, ZENUX_DIR: tmp },
    })
    const out = r.stdout || ''
    if (r.status === 0 && out.includes('ZNXR_') && !out.includes(canary)) {
      const stable = path.join(BIN, 'znxr-hook') // stable name the hook entry points at
      fs.copyFileSync(bin, stable)
      fs.chmodSync(stable, 0o755)
      return shQuote(stable)
    }
  } catch { /* fall through to Node */ } finally {
    try { fs.rmSync(tmp, { recursive: true, force: true }) } catch { /* ignore */ }
  }
  return nodeCmd
}
const PRE_CMD = selectPreCmd()

type HookEntry = { matcher: string; hooks: { type: string; command: string }[] }

// An entry is "ours" if any command references the Zenux hook bundles. Used to
// replace only our entries on re-run while leaving the user's other hooks intact.
const isZenux = (e: any): boolean =>
  Array.isArray(e?.hooks) &&
  e.hooks.some((h: any) => typeof h?.command === 'string' && /znxr-(post-|prompt-)?hook(\.(js|ts))?\b/.test(h.command))

const keepOthers = (a: any): HookEntry[] => (Array.isArray(a) ? a.filter(e => !isZenux(e)) : [])

function writePrivateJson(file: string, value: unknown): void {
  const dir = path.dirname(file)
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 })
  fs.chmodSync(dir, 0o700)
  const tmp = path.join(dir, `.${path.basename(file)}.zenux-${process.pid}`)
  try {
    fs.writeFileSync(tmp, JSON.stringify(value, null, 2) + '\n', { mode: 0o600 })
    fs.renameSync(tmp, file)
  } finally {
    try { fs.rmSync(tmp, { force: true }) } catch { /* ignore */ }
  }
}

function wireHooks(): void {
  let s: any = {}
  if (fs.existsSync(SETTINGS)) {
    try { s = JSON.parse(fs.readFileSync(SETTINGS, 'utf8')) }
    catch { throw new Error(`refusing to replace invalid Claude hook config: ${SETTINGS}`) }
  }
  if (!s || typeof s !== 'object' || Array.isArray(s)) {
    throw new Error(`refusing to replace non-object Claude hook config: ${SETTINGS}`)
  }
  s.hooks = s.hooks || {}
  s.hooks.PreToolUse = [
    ...keepOthers(s.hooks.PreToolUse),
    { matcher: PRE_MATCHER, hooks: [{ type: 'command', command: PRE_CMD }] },
  ]
  s.hooks.PostToolUse = [
    ...keepOthers(s.hooks.PostToolUse),
    { matcher: POST_MATCHER, hooks: [{ type: 'command', command: POST_CMD }] },
  ]
  // #194: the prompt boundary. UserPromptSubmit takes no matcher — it is not per-tool — so
  // the entry carries only the command. Without this, a credential pasted into the chat
  // reaches the model untouched no matter how well the tool boundary is guarded.
  s.hooks.UserPromptSubmit = [
    ...keepOthers(s.hooks.UserPromptSubmit),
    { hooks: [{ type: 'command', command: PROMPT_CMD }] },
  ]
  writePrivateJson(SETTINGS, s)
  unwireLegacy()
}

// Strip Zenux hook entries from the pre-#472 file. Anything that is not ours stays.
// The file stays too: other tools keep their own local settings there.
function unwireLegacy(): void {
  if (!fs.existsSync(LEGACY_SETTINGS)) return
  let s: any
  try { s = JSON.parse(fs.readFileSync(LEGACY_SETTINGS, 'utf8')) }
  catch { return }
  if (!s || typeof s !== 'object' || Array.isArray(s) || !s.hooks || typeof s.hooks !== 'object') return

  let changed = false
  for (const ev of ['PreToolUse', 'PostToolUse', 'UserPromptSubmit']) {
    const before = s.hooks[ev]
    if (!Array.isArray(before)) continue
    const after = keepOthers(before)
    if (after.length !== before.length) { s.hooks[ev] = after; changed = true }
  }
  if (!changed) return
  writePrivateJson(LEGACY_SETTINGS, s)
  console.log(`[zenux] migrated hook wiring out of ${LEGACY_SETTINGS} (it only covered one project)`)
}

// Codex uses the same event names and PreToolUse/UserPromptSubmit output contracts, but its
// PostToolUse contract replaces a blocked result instead of accepting `updatedToolOutput`.
// Mark only that command so znxr-post-hook can emit the correct, fail-closed response shape.
// Codex requires the user to review/trust a new command hook with `/hooks`; the connector
// deliberately does not edit Codex's trust database or bypass that security boundary.
export function wireCodexHooks(): boolean {
  const codexDir = path.dirname(CODEX_HOOKS)
  if (!fs.existsSync(codexDir) && !hasCmd('codex')) return false

  let s: any = {}
  if (fs.existsSync(CODEX_HOOKS)) {
    try { s = JSON.parse(fs.readFileSync(CODEX_HOOKS, 'utf8')) }
    catch { throw new Error(`refusing to replace invalid Codex hook config: ${CODEX_HOOKS}`) }
  }
  if (!s || typeof s !== 'object' || Array.isArray(s)) {
    throw new Error(`refusing to replace non-object Codex hook config: ${CODEX_HOOKS}`)
  }
  s.hooks = s.hooks && typeof s.hooks === 'object' && !Array.isArray(s.hooks) ? s.hooks : {}
  s.hooks.PreToolUse = [
    ...keepOthers(s.hooks.PreToolUse),
    { matcher: PRE_MATCHER, hooks: [{ type: 'command', command: PRE_CMD, timeout: 10, statusMessage: 'Zenux: scanning tool input' }] },
  ]
  s.hooks.PostToolUse = [
    ...keepOthers(s.hooks.PostToolUse),
    { matcher: POST_MATCHER, hooks: [{ type: 'command', command: nodeHook('znxr-post-hook.js', 'codex'), timeout: 10, statusMessage: 'Zenux: scanning tool output' }] },
  ]
  s.hooks.UserPromptSubmit = [
    ...keepOthers(s.hooks.UserPromptSubmit),
    { hooks: [{ type: 'command', command: PROMPT_CMD, timeout: 10, statusMessage: 'Zenux: scanning prompt' }] },
  ]

  writePrivateJson(CODEX_HOOKS, s)
  return true
}

// ── process control ──────────────────────────────────────────────────────────
// #183: only signals the recorded pid if it's still verifiably our daemon (see
// lib/daemon-pid) — a stale/reused pid is never blindly killed.
function stopManualDaemon(): void {
  stopRecordedDaemon(ZENUX_DIR)
}

function run(cmd: string, args: string[]): boolean {
  try {
    const r = spawnSync(cmd, args, { stdio: 'ignore', env: process.env })
    return r.status === 0
  } catch { return false }
}

function hasCmd(cmd: string): boolean {
  return run('sh', ['-c', `command -v ${cmd} >/dev/null 2>&1`])
}

// ── autostart: keep the daemon alive across reboots/logouts ───────────────────
// Returns true if an autostart manager (systemd/launchd) now owns the daemon and
// reports it running; false means the caller should fall back to a detached spawn.
function installAutostartLinux(): boolean {
  // Requires a user systemd instance (desktop session). Best-effort.
  if (!hasCmd('systemctl')) return false
  const unitDir = path.join(HOME, '.config', 'systemd', 'user')
  const unit = path.join(unitDir, 'zenux-daemon.service')
  const body = `[Unit]
Description=Zenux daemon — local secrets monitor (http://localhost:${PORT})
After=default.target

[Service]
Type=simple
Environment=HOME=${HOME}
Environment=ZENUX_DIR=${ZENUX_DIR}
ExecStart=${NODE} ${DAEMON_JS} --daemon
Restart=on-failure
RestartSec=2

[Install]
WantedBy=default.target
`
  try {
    fs.mkdirSync(unitDir, { recursive: true })
    fs.writeFileSync(unit, body)
  } catch { return false }
  run('systemctl', ['--user', 'daemon-reload'])
  // enable (boot/login) + start now; restart to pick up a new binary on re-run.
  const ok = run('systemctl', ['--user', 'enable', 'zenux-daemon.service']) &&
             run('systemctl', ['--user', 'restart', 'zenux-daemon.service'])
  // Let the daemon outlive the login session if the OS allows it (no sudo).
  run('loginctl', ['enable-linger', os.userInfo().username])
  return ok
}

function installAutostartMac(): boolean {
  if (!hasCmd('launchctl')) return false
  const plistDir = path.join(HOME, 'Library', 'LaunchAgents')
  const plist = path.join(plistDir, 'com.zenux.daemon.plist')
  const body = `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>com.zenux.daemon</string>
  <key>ProgramArguments</key>
  <array>
    <string>${NODE}</string>
    <string>${DAEMON_JS}</string>
    <string>--daemon</string>
  </array>
  <key>EnvironmentVariables</key>
  <dict><key>HOME</key><string>${HOME}</string><key>ZENUX_DIR</key><string>${ZENUX_DIR}</string></dict>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><true/>
</dict>
</plist>
`
  try {
    fs.mkdirSync(plistDir, { recursive: true })
    fs.writeFileSync(plist, body)
  } catch { return false }
  run('launchctl', ['unload', plist])           // ignore failure on first run
  return run('launchctl', ['load', '-w', plist])
}

function spawnDetached(): number {
  fs.mkdirSync(ZENUX_DIR, { recursive: true, mode: 0o700 })
  const log = fs.openSync(path.join(ZENUX_DIR, 'daemon.log'), 'a')
  const child = spawn(NODE, [DAEMON_JS, '--daemon'], {
    detached: true,
    stdio: ['ignore', log, log],
    env: { ...process.env, HOME, ZENUX_DIR },
  })
  child.unref()
  fs.writeFileSync(path.join(ZENUX_DIR, 'daemon.pid'), String(child.pid))
  return child.pid ?? 0
}

// ── health check: confirm the daemon actually answers ─────────────────────────
function ping(): Promise<boolean> {
  return new Promise(resolve => {
    const req = http.get({ host: '127.0.0.1', port: PORT, path: '/api/status', timeout: 1000 }, res => {
      res.resume()
      resolve(res.statusCode === 200)
    })
    req.on('timeout', () => { req.destroy(); resolve(false) })
    req.on('error', () => resolve(false))
  })
}

async function waitHealthy(tries = 20): Promise<boolean> {
  for (let i = 0; i < tries; i++) {
    if (await ping()) return true
    await new Promise(r => setTimeout(r, 400))
  }
  return false
}

// Read the daemon's honest status (proxy listening? CA trusted?) so the connector
// can report reality and surface the opt-in egress step instead of guessing.
function getStatus(): Promise<{ proxy?: boolean; ca?: boolean; version?: string } | null> {
  return new Promise(resolve => {
    const req = http.get({ host: '127.0.0.1', port: PORT, path: '/api/status', timeout: 1000 }, res => {
      let body = ''
      res.on('data', c => (body += c))
      res.on('end', () => { try { resolve(JSON.parse(body)) } catch { resolve(null) } })
    })
    req.on('timeout', () => { req.destroy(); resolve(null) })
    req.on('error', () => resolve(null))
  })
}

// Put a `zenux` command on PATH so users run `zenux verify`, not `node …/znxr-verify.js`.
// Writes a launcher into ~/.local/bin (on PATH for most modern shells); if not, we say how
// to add it. Best-effort — never fails the install.
function installCli(): string {
  // The launcher is a bash script. On Windows it would land in ~/.local/bin, unrunnable from
  // PowerShell, and the line below claimed "CLI installed" right above install.ps1's own note
  // that no `zenux` command exists on Windows (#263). Say the one thing that works instead.
  // install.ps1 sets up the Windows `zenux` command (zenux.cmd, #263) after this returns.
  if (os.platform() === 'win32') {
    return `[zenux] on Windows the installer adds the zenux command next; until then:  node "${path.join(BIN, 'znxr-verify.js')}"`
  }
  const src = path.join(BIN, 'zenux')
  if (!fs.existsSync(src)) return ''
  try { fs.chmodSync(src, 0o755) } catch { /* ignore */ }
  const localBin = path.join(HOME, '.local', 'bin')
  const link = path.join(localBin, 'zenux')
  try {
    fs.mkdirSync(localBin, { recursive: true })
    fs.writeFileSync(
      link,
      `#!/usr/bin/env bash\nexec env ZENUX_DIR=${JSON.stringify(ZENUX_DIR)} ZNXR_PORT=${PORT} bash ${JSON.stringify(src)} "$@"\n`,
      { mode: 0o755 },
    )
    const onPath = (process.env.PATH || '').split(path.delimiter).includes(localBin)
    return onPath
      ? `[zenux] CLI ready — run:  zenux verify`
      : `[zenux] CLI installed but ${localBin} is not on this shell's PATH — run now:  ${link} verify\n`
        + `[zenux] for future shells, add ${localBin} to PATH; then you can run:  zenux verify`
  } catch {
    return `[zenux] CLI not installed; use:  node ${path.join(BIN, 'znxr-verify.js')}`
  }
}

// An existing ~/.zenux/vault.db this build cannot use. Found on a real Windows machine whose
// ~/.zenux still held a SQLite vault from a pre-release build: the install printed success,
// and only `zenux verify` showed 13 of 20 checks failing. The vault code already refuses to
// overwrite such a file (#209), which is right — but the installer has to say so, at the one
// moment the user is reading its output. Returns null when the vault is absent or usable.
export function vaultProblem(dir: string = ZENUX_DIR): string | null {
  const db = path.join(dir, 'vault.db')
  if (!fs.existsSync(db)) return null
  let raw: Buffer
  try { raw = fs.readFileSync(db) } catch (e) {
    return `it cannot be opened (${(e as NodeJS.ErrnoException)?.code || 'error'}); another program may be holding it`
  }
  if (raw.subarray(0, 15).toString('latin1') === 'SQLite format 3') {
    return 'it is a SQLite vault from an older, pre-release Zenux build'
  }
  try {
    const j = JSON.parse(raw.toString('utf8'))
    if (j === null || typeof j !== 'object' || Array.isArray(j)) return 'it is not a vault object'
  } catch {
    return 'it is not valid JSON (damaged, or written by another program)'
  }
  return null
}

// Something answered on the daemon port, but is it THIS install? An older daemon still
// running (same field case as above) answered the health check, so the installer printed
// "daemon is up" while its own daemon had never started. /api/status carries the version
// (#168); a daemon that does not report one predates that field.
export function foreignDaemon(st: { version?: string } | null, mine: string): string | null {
  if (!st) return null
  if (!st.version) return 'an older build that does not report its version'
  return st.version === mine ? null : `version ${st.version}, while this install is ${mine}`
}

// ── main ─────────────────────────────────────────────────────────────────────
async function main(): Promise<void> {
  fs.mkdirSync(ZENUX_DIR, { recursive: true, mode: 0o700 })

  // Create the CA before the first hook can need it (#380). The PreToolUse hook refuses to
  // inject proxy routing unless `ca/ca.crt` already exists, and nothing else created it on a
  // fresh install: the CA was only ever generated lazily by certForHost()/caCertPath(), which
  // run when a request REACHES the proxy — and no request can reach the proxy while routing is
  // off. A brand-new customer therefore had no egress mediation at all, silently, until
  // something unrelated happened to touch the CA. Measured by clean-install-sandbox.sh, which
  // reported DEGRADED with "the local CA is missing" on a genuinely fresh install.
  //
  // Cheap and idempotent: ensureCA() returns immediately when the files are already there.
  try { ensureCA() } catch { /* the daemon retries lazily; never block wiring on it */ }

  stopManualDaemon()
  wireHooks()
  const codexWired = wireCodexHooks()
  const cliMsg = installCli()

  const platform = os.platform()
  let managed = false
  if (platform === 'linux') managed = installAutostartLinux()
  else if (platform === 'darwin') managed = installAutostartMac()

  if (!managed) spawnDetached() // fallback: detached process (survives the terminal, not reboot)

  let healthy = await waitHealthy()

  // #258: `managed` is INFERRED from systemctl/launchctl exit codes, never verified. A service
  // manager that exits 0 without bringing up a listener on ZNXR_PORT — a stale unit, a unit
  // pinned to another port, lingering disabled, an SELinux denial — used to end the install
  // right here with no recovery and a pointer to a log file that the systemd path never
  // creates. The manager saying yes is not evidence; the daemon answering is. So fall back to
  // the detached spawn even when it claimed success, and re-check.
  let fellBack = false
  if (!healthy && managed) {
    console.warn(`[zenux] the service manager reported success but nothing is answering on :${PORT} — starting the daemon directly`)
    spawnDetached()
    fellBack = true
    healthy = await waitHealthy()
  }

  console.log(`[zenux] hooks wired for every project (existing hooks preserved) -> ${SETTINGS}`)
  if (codexWired) {
    console.log(`[zenux] Codex hooks wired (existing hooks preserved) -> ${CODEX_HOOKS}`)
    console.log('[zenux] Codex security boundary: open /hooks, review and trust the three Zenux commands, then start a fresh Codex session')
  }

  // #242: we have just written the CLI wiring. If the plugin is ALSO enabled, Claude Code
  // will now run both on every tool call — duplicate audit rows and stacked latency, with no
  // symptom the user can see. Say so here, at the one moment the user is looking at installer
  // output and has not yet restarted Claude Code (which is when the change would take effect).
  // A warning, not a refusal: the install itself is correct and protective, and silently
  // undoing a choice the user made in their own settings.json is not ours to do.
  const wiring = detectWiring(path.join(HOME, '.claude'))
  if (wiring.doubled) {
    console.warn('')
    for (const line of doubleWiringMessage(wiring).split('\n')) console.warn(`[zenux] ${line}`)
    console.warn('')
  }
  const problem = vaultProblem()
  if (problem) {
    console.warn('')
    console.warn(`[zenux] WARNING: ${path.join(ZENUX_DIR, 'vault.db')} cannot be used: ${problem}.`)
    console.warn('[zenux]   Zenux will not overwrite it. Until it is moved aside, tool calls that carry a')
    console.warn('[zenux]   credential are BLOCKED and pasted credentials are refused (nothing leaks).')
    console.warn('[zenux]   To start fresh, move vault.db, every vault.db-* file and the key file next to it')
    console.warn('[zenux]   into a backup folder (do not delete them: tokens in your files may depend on them),')
    console.warn('[zenux]   then run this installer again.')
    console.warn('')
  }
  const foreign = healthy ? foreignDaemon(await getStatus(), getInstalledVersion(__dirname)) : null
  if (foreign) {
    console.warn('')
    console.warn(`[zenux] WARNING: something else is answering on :${PORT}: ${foreign}.`)
    console.warn('[zenux]   Usually an older Zenux that is still running. Its hooks and vault are not this')
    console.warn('[zenux]   install\'s. Stop that process (and whatever starts it at login), then run this installer again.')
    console.warn('')
  }
  if (healthy && !foreign) {
    console.log(`[zenux] daemon is up and answering -> http://localhost:${PORT}`)
    console.log(managed
      ? `[zenux] autostart enabled (${platform === 'darwin' ? 'launchd' : 'systemd --user'}) — it will restart on reboot/login`
      : `[zenux] running as a detached process (no autostart manager found — re-run this if it stops)`)
    // The loopback listener is an enforcement/diagnostic endpoint, not the customer-facing
    // dashboard. Keep that distinction explicit: the dashboard has a public Vercel origin,
    // while cloud visibility is optional and must be configured before it can show events.
    // #411: these two lines were the wrong way round, and the ordering was not cosmetic. The
    // hosted page is a marketing surface: a public HTTPS origin cannot reach a loopback daemon
    // (Chrome's Private Network Access plus mixed-content rules block ws:// and http:// from
    // it — verified in-browser), so it can never show this customer their own events. The
    // LOCAL dashboard is the product surface, and calling it "diagnostics only" while sending
    // people to a page that structurally cannot see their data is how a working feature gets
    // mistaken for a broken one.
    console.log(`[zenux] your live dashboard: http://127.0.0.1:${PORT}`)
    console.log(`[zenux]   it shows every credential Zenux protects, as it happens. Nothing leaves this machine.`)
    console.log(`[zenux] restart Claude Code so its hooks load`)
    if (cliMsg) console.log(cliMsg)

    // Egress: the hook ALREADY hides secrets from the agent (works now). Resolving
    // tokens back at the network edge needs the proxy + the local CA trusted. The
    // proxy runs with the daemon; trusting the CA is a deliberate, reversible opt-in
    // (it modifies the system trust store), so we surface the command, never auto-run it.
    const st = await getStatus()
    const launch = path.join(BIN, 'znxr-launch.js')
    if (st?.proxy) console.log(`[zenux] egress proxy running -> http://localhost:${PROXY_PORT}`)
    // Auto-egress (#45): the hook routes a tokenized shell command through the proxy
    // automatically, with env-scoped CA trust (no sudo). So resolution for the agent's
    // own curl/python/git/wget calls works out of the box.
    console.log(`[zenux] egress resolution is ON for the agent's shell commands (curl/python/git/wget):`)
    console.log(`[zenux]   a tokenized command is auto-routed through the proxy and resolves at its`)
    console.log(`[zenux]   bound host only — no sudo, no wrapper. (Disable with ZNXR_AUTO_EGRESS=0.)`)
    if (st?.ca) {
      console.log(`[zenux] system-wide CA also trusted — transparent coverage incl. non-proxy-aware clients.`)
    } else {
      console.log(`[zenux] OPTIONAL: Node-native HTTP ignores proxy env, so it won't auto-resolve. For`)
      console.log(`[zenux]   transparent coverage of those, trust the CA system-wide (reversible, sudo):`)
      console.log(`[zenux]     node ${launch} --install-ca   # prints the exact sudo command to review`)
    }
  } else if (foreign) {
    // Already explained above; "did not respond" would be false (something did) and would send
    // the user to a log file that has nothing to do with the process actually holding the port.
    console.error(`[zenux] ERROR: install incomplete — this install's daemon could not take :${PORT}.`)
    process.exitCode = 1
  } else {
    console.error(`[zenux] ERROR: the daemon did not respond on http://localhost:${PORT}`)
    // Name the log that actually exists for the path that ran. Pointing at ~/.zenux/daemon.log
    // after the systemd path is worse than saying nothing: the file is not there, so the one
    // instruction we give a stuck user cannot be followed (#258).
    const detachedLog = path.join(ZENUX_DIR, 'daemon.log')
    if (fellBack || !managed) {
      console.error(fs.existsSync(detachedLog)
        ? `[zenux] check the log: ${detachedLog}`
        : `[zenux] no log was written to ${detachedLog} — the daemon did not get far enough to open it.`)
      console.error(`[zenux] run it in the foreground to see why: node ${DAEMON_JS} --daemon`)
    } else {
      console.error(`[zenux] the service manager owns it — check: journalctl --user -u zenux-daemon -n 50`)
    }
    process.exitCode = 1
  }
}

if (require.main === module) main()
