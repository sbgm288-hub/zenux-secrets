// Local root CA + on-the-fly per-host leaf certs for the TLS MITM egress proxy.
//
// openssl only (present on every target box) — no native deps, nothing leaves
// the machine. The CA private key lives at ~/.zenux/ca/ca.key (0600). Trusting
// this CA system-wide is what lets the proxy terminate TLS transparently, so the
// install step is gated and reversible (see znxr-launch --install-ca / --uninstall-ca).

import { spawnSync } from 'child_process'
import * as fs from 'fs'
import * as path from 'path'
import * as os from 'os'

const DIR = process.env.ZENUX_DIR || path.join(os.homedir(), '.zenux')
const CA_DIR = path.join(DIR, 'ca')
const HOSTS = path.join(CA_DIR, 'hosts')

export const CA_KEY = path.join(CA_DIR, 'ca.key')
export const CA_CRT = path.join(CA_DIR, 'ca.crt')
const LEAF_KEY = path.join(CA_DIR, 'leaf.key')

// Where update-ca-certificates picks up a custom root on Debian/Kali/Ubuntu.
export const SYSTEM_CA = '/usr/local/share/ca-certificates/zenux-local-ca.crt'

function ssl(args: string[], input?: string) {
  const r = spawnSync('openssl', args, { input, encoding: 'utf8' })
  if (r.status !== 0) {
    throw new Error(`openssl ${args.join(' ')} failed: ${r.stderr || r.stdout}`)
  }
  return r.stdout
}

function ensureDirs() {
  fs.mkdirSync(HOSTS, { recursive: true, mode: 0o700 })
}

/** Generate the root CA + shared leaf key once. Idempotent. */
export function ensureCA(): void {
  ensureDirs()
  if (!fs.existsSync(CA_KEY) || !fs.existsSync(CA_CRT)) {
    ssl(['genrsa', '-out', CA_KEY, '2048'])
    fs.chmodSync(CA_KEY, 0o600)
    ssl([
      'req', '-x509', '-new', '-nodes', '-key', CA_KEY, '-sha256',
      '-days', '3650', '-out', CA_CRT,
      '-subj', '/O=Zenux/CN=Zenux Local CA',
      '-addext', 'basicConstraints=critical,CA:TRUE,pathlen:0',
      '-addext', 'keyUsage=critical,keyCertSign,cRLSign',
    ])
    fs.chmodSync(CA_CRT, 0o644)
  }
  if (!fs.existsSync(LEAF_KEY)) {
    ssl(['genrsa', '-out', LEAF_KEY, '2048'])
    fs.chmodSync(LEAF_KEY, 0o600)
  }
}

const memCache = new Map<string, { key: string; cert: string }>()

/** Leaf cert for `host`, signed by the local CA. Cached on disk + in memory. */
export function certForHost(host: string): { key: string; cert: string } {
  ensureCA()
  const safe = host.replace(/[^a-zA-Z0-9.-]/g, '_')
  const cached = memCache.get(safe)
  if (cached) return cached

  const crtFile = path.join(HOSTS, `${safe}.crt`)
  if (!fs.existsSync(crtFile)) {
    const csr = ssl(['req', '-new', '-key', LEAF_KEY, '-subj', `/CN=${host}`])
    const extFile = path.join(HOSTS, `${safe}.ext`)
    fs.writeFileSync(extFile, [
      'basicConstraints=CA:FALSE',
      'keyUsage=digitalSignature,keyEncipherment',
      'extendedKeyUsage=serverAuth',
      `subjectAltName=${host.match(/^[0-9.]+$/) ? 'IP' : 'DNS'}:${host}`,
      '',
    ].join('\n'))
    const csrFile = path.join(HOSTS, `${safe}.csr`)
    fs.writeFileSync(csrFile, csr)
    ssl([
      'x509', '-req', '-in', csrFile,
      '-CA', CA_CRT, '-CAkey', CA_KEY, '-CAcreateserial',
      '-days', '825', '-sha256', '-extfile', extFile, '-out', crtFile,
    ])
    fs.rmSync(csrFile, { force: true })
    fs.rmSync(extFile, { force: true })
  }

  const pair = {
    key: fs.readFileSync(LEAF_KEY, 'utf8'),
    cert: fs.readFileSync(crtFile, 'utf8'),
  }
  memCache.set(safe, pair)
  return pair
}

/** PEM of the root CA cert (for NODE_EXTRA_CA_CERTS / curl --cacert). */
export function caCertPath(): string {
  ensureCA()
  return CA_CRT
}

/**
 * Does the CA FILE exist? Deliberately does not call ensureCA(), because that would create it
 * and a readiness check that creates state is not a readiness check (the same trap caCertPath()
 * sets). This is what the PreToolUse hook requires before it will inject proxy routing at all —
 * no CA file means no routing, which since #380 means no egress boundary for that command.
 */
export function caCertExists(): boolean {
  try { return fs.existsSync(CA_CRT) } catch { return false }
}

/** True only if our CA is actually installed in the system trust store. */
export function caInstalled(): boolean {
  try {
    if (!fs.existsSync(SYSTEM_CA) || !fs.existsSync(CA_CRT)) return false
    return fs.readFileSync(SYSTEM_CA, 'utf8').trim() === fs.readFileSync(CA_CRT, 'utf8').trim()
  } catch {
    return false
  }
}

// Result of an install/uninstall attempt. We NEVER auto-sudo: trusting a root CA
// system-wide is a privileged, high-blast-radius action, so when elevation is
// needed we hand the exact command back for the user to run and confirm.
export interface CATrustResult {
  ok: boolean            // CA is now in the desired state (or already was)
  changed: boolean       // did we actually modify the system trust store
  needsSudo?: boolean     // caller should surface `command` for the user to run
  command?: string        // the exact privileged command to run
  message: string
}

const isRoot = () => typeof process.getuid === 'function' && process.getuid() === 0

/** Trust the local root CA system-wide. Idempotent, reversible, never auto-sudo. */
export function installCA(): CATrustResult {
  ensureCA()
  if (caInstalled()) return { ok: true, changed: false, message: 'Zenux CA already trusted.' }
  if (process.platform === 'darwin') {
    return {
      ok: false, changed: false, needsSudo: true,
      command: `sudo security add-trusted-cert -d -r trustRoot -k /Library/Keychains/System.keychain ${CA_CRT}`,
      message: 'Trust the Zenux CA (high-blast-radius — review first). Run:',
    }
  }
  if (process.platform !== 'linux') {
    return { ok: false, changed: false, message: `Unsupported platform ${process.platform}; install ${CA_CRT} manually.` }
  }
  const command = `sudo cp ${CA_CRT} ${SYSTEM_CA} && sudo update-ca-certificates`
  if (!isRoot()) {
    return {
      ok: false, changed: false, needsSudo: true, command,
      message: 'Trusting the Zenux CA modifies the system trust store and needs root (review first). Run:',
    }
  }
  try {
    fs.copyFileSync(CA_CRT, SYSTEM_CA)
    const r = spawnSync('update-ca-certificates', [], { encoding: 'utf8' })
    if (r.status !== 0) throw new Error(r.stderr || r.stdout)
    return { ok: true, changed: true, message: 'Zenux CA installed into the system trust store.' }
  } catch (e) {
    return { ok: false, changed: false, needsSudo: true, command, message: `Auto-install failed (${(e as Error).message}). Run manually:` }
  }
}

/** Remove the local root CA from the system trust store. Idempotent, never auto-sudo. */
export function uninstallCA(): CATrustResult {
  if (process.platform === 'darwin') {
    if (!caInstalled()) return { ok: true, changed: false, message: 'Zenux CA not trusted.' }
    return {
      ok: false, changed: false, needsSudo: true,
      command: `sudo security delete-certificate -c "Zenux Local CA" /Library/Keychains/System.keychain`,
      message: 'Remove the Zenux CA. Run:',
    }
  }
  if (!fs.existsSync(SYSTEM_CA)) return { ok: true, changed: false, message: 'Zenux CA was not in the system trust store.' }
  const command = `sudo rm -f ${SYSTEM_CA} && sudo update-ca-certificates --fresh`
  if (!isRoot()) {
    return { ok: false, changed: false, needsSudo: true, command, message: 'Removing the Zenux CA needs root. Run:' }
  }
  try {
    fs.rmSync(SYSTEM_CA, { force: true })
    const r = spawnSync('update-ca-certificates', ['--fresh'], { encoding: 'utf8' })
    if (r.status !== 0) throw new Error(r.stderr || r.stdout)
    return { ok: true, changed: true, message: 'Zenux CA removed from the system trust store.' }
  } catch (e) {
    return { ok: false, changed: false, needsSudo: true, command, message: `Auto-removal failed (${(e as Error).message}). Run manually:` }
  }
}
