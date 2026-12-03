// CLI entry for the egress half of Zenux.
//   --install-ca     trust the local root CA system-wide (gated; never auto-sudo —
//                    prints the exact privileged command when elevation is needed)
//   --uninstall-ca   remove it (reversible)
//   -- <cmd...>      run a command with its traffic routed through the egress proxy,
//                    trusting the proxy's MITM cert via NODE_EXTRA_CA_CERTS. This is
//                    env-scoped: it touches NO system trust store, so it works (and
//                    is the right way to test) without --install-ca.

import { spawn } from 'child_process'
import { ensureCA, caCertPath, installCA, uninstallCA, type CATrustResult } from './lib/ca'
import { start } from './znxr-proxy'

const PROXY_PORT = Number(process.env.ZNXR_PROXY_PORT || 14322)
const args = process.argv.slice(2)

function printTrust(r: CATrustResult): void {
  console.error(`[znxr] ${r.message}`)
  if (r.command) console.error(`\n  ${r.command}\n`)
}

if (args[0] === '--install-ca') {
  printTrust(installCA())
  process.exit(0)
} else if (args[0] === '--uninstall-ca') {
  printTrust(uninstallCA())
  process.exit(0)
} else if (args[0] === '--') {
  const cmd = args[1]
  if (!cmd) { console.error('usage: znxr-launch -- <command> [args...]'); process.exit(2) }
  ensureCA()

  // Bring the proxy up in THIS process if the daemon isn't already serving it.
  const server = start(PROXY_PORT)
  server.on('error', (e: NodeJS.ErrnoException) => {
    if (e.code !== 'EADDRINUSE') { console.error('[znxr] proxy error:', e.message); process.exit(1) }
    // EADDRINUSE => the daemon already runs the proxy; reuse it.
  })

  // Give the listener a tick, then run the child UNDER the proxy. Must be async
  // spawn (not spawnSync): the proxy lives in this same event loop, so a blocking
  // child would deadlock its own egress requests.
  setTimeout(() => {
    // Under the proxy the child only ever terminates TLS at the MITM proxy (whose
    // per-host leaf is signed by our CA), so pointing every common client's trust
    // at our CA is correct. NODE_EXTRA_CA_CERTS is additive; the others (curl,
    // python, git, openssl) scope trust for this child only — no system change.
    const ca = caCertPath()
    const env = {
      ...process.env,
      HTTP_PROXY:  `http://127.0.0.1:${PROXY_PORT}`,
      HTTPS_PROXY: `http://127.0.0.1:${PROXY_PORT}`,
      http_proxy:  `http://127.0.0.1:${PROXY_PORT}`,
      https_proxy: `http://127.0.0.1:${PROXY_PORT}`,
      NO_PROXY: '', no_proxy: '',
      NODE_EXTRA_CA_CERTS: ca,
      CURL_CA_BUNDLE: ca,
      REQUESTS_CA_BUNDLE: ca,
      GIT_SSL_CAINFO: ca,
      SSL_CERT_FILE: ca,
    }
    const child = spawn(cmd, args.slice(2), { stdio: 'inherit', env })
    child.on('error', e => { console.error('[znxr] command failed:', e.message); process.exit(1) })
    child.on('close', code => process.exit(code ?? 0))
  }, 200)
} else {
  console.error('usage: znxr-launch --install-ca | --uninstall-ca | -- <command> [args...]')
  process.exit(2)
}
