// Zenux CLI for Windows (#263). The Linux/macOS `zenux` command is a bash script
// (apps/installer/zenux) that PowerShell and cmd cannot run, so Windows users had to type
// `node "$HOME\.zenux\bin\znxr-verify.js"`. This is the same dispatcher in Node: zenux.cmd
// (put on the user PATH by install.ps1) forwards every argument here unchanged.
//
// Kept to the subcommands that already have a Node entrypoint in the bundle, with the same
// output as the bash version. The bash CLI is unchanged; this file is not used on Linux/macOS.
import * as fs from 'fs'
import * as https from 'https'
import * as path from 'path'
import { spawnSync } from 'child_process'

// The bundle directory. ZENUX_CLI_BIN exists only so the test suite can point the dispatcher
// at stand-in entrypoints; a real install never sets it.
const BIN = process.env.ZENUX_CLI_BIN || __dirname
const PORT = process.env.ZNXR_PORT || '14323'

export const ENTRYPOINTS: Record<string, string> = {
  verify: 'znxr-verify.js',
  status: 'znxr-status.js',
  restore: 'znxr-restore.js',
  rotate: 'znxr-rotate.js',
  launch: 'znxr-launch.js',
  uninstall: 'znxr-uninstall.js',
}

const HELP = `zenux - AI secret gate for Claude Code and Codex

  zenux verify       prove interception on THIS machine (fresh canary + your own checks)
  zenux status       am I protected right now?  (--verbose for detail, --json for machines)
  zenux version      installed daemon version
  zenux version --check
                     look up the latest published version (network call)
  zenux dashboard    where your live protection dashboard is
  zenux restore --list   which of your files currently hold ZNXR_ tokens (and why they 401)
  zenux restore --all    put the real secrets back into every one of them
  zenux restore <f>      put the real secrets back into one file
  zenux rotate <token>   point a token at a new credential (terminal only, audited)
  zenux uninstall    remove Zenux (your other Claude Code/Codex hooks are kept)

Zenux makes no network calls of its own unless you run \`zenux version --check\`
or explicitly configure cloud sync.

Source:   https://github.com/sbgm288-hub/zenux-secrets  (MIT License)`

function installedVersion(): string {
  try { return fs.readFileSync(path.join(BIN, 'VERSION'), 'utf8').trim() } catch { return 'unknown' }
}

function fetchPublished(): Promise<string> {
  return new Promise(resolve => {
    const req = https.get('https://zenux-secrets.vercel.app/VERSION', { timeout: 8000 }, res => {
      let body = ''
      res.on('data', c => (body += c))
      res.on('end', () => resolve(res.statusCode === 200 ? body.trim() : ''))
    })
    req.on('timeout', () => { req.destroy(); resolve('') })
    req.on('error', () => resolve(''))
  })
}

export async function main(argv: string[]): Promise<number> {
  const cmd = argv[0] || 'help'
  const rest = argv.slice(1)

  const entry = ENTRYPOINTS[cmd]
  if (entry) {
    const file = path.join(BIN, entry)
    if (!fs.existsSync(file)) {
      console.error(`[zenux] ${entry} is missing from ${BIN}. Reinstall: irm https://zenux-secrets.vercel.app/install.ps1 | iex`)
      return 1
    }
    const r = spawnSync(process.execPath, [file, ...rest], { stdio: 'inherit' })
    return r.status ?? 1
  }

  if (cmd === 'dashboard') {
    console.log(`Your live dashboard:  http://127.0.0.1:${PORT}`)
    console.log('  Served locally by the Zenux daemon. Open the numeric address shown above;')
    console.log('  host names are rejected by design.')
    return 0
  }

  if (cmd === 'version' || cmd === '-v' || cmd === '--version') {
    const installed = installedVersion()
    console.log(`zenux (bundled) ${installed}`)
    if (rest[0] === '--check') {
      console.log('[zenux] contacting zenux-secrets.vercel.app for the published version...')
      const latest = await fetchPublished()
      if (!latest) {
        console.log('[zenux] could not reach the published version (offline, or the host is down).')
        return 1
      }
      console.log(`published: ${latest}`)
      if (latest === installed) {
        console.log('[zenux] up to date.')
      } else {
        console.log('[zenux] a different build is published. To update:')
        console.log('          irm https://zenux-secrets.vercel.app/install.ps1 | iex')
        console.log('        Your vault, audit log and hooks are preserved; only ~/.zenux/bin is replaced.')
      }
    } else {
      console.log('to look for a newer build, run: zenux version --check')
      console.log('(this one command contacts zenux-secrets.vercel.app)')
    }
    return 0
  }

  console.log(HELP)
  return 0
}

if (require.main === module) {
  main(process.argv.slice(2)).then(code => { process.exitCode = code })
}
