// Guards #190: demo/zenux-demo.sh (the "hiding half" client demo) used to hardcode
// node_modules/.bin/ts-node and crash with a raw bash error on a completely fresh
// clone (no npm install run yet) — exactly the state a prospect's machine is in,
// and exactly the moment (mid screen-share) the failure would surface. Proves the
// fix by copying daemon/ into a fresh temp dir with node_modules stripped, running
// the real script there, and asserting it completes end-to-end on its own.
import * as fs from 'fs'
import * as os from 'os'
import * as path from 'path'
import { spawnSync } from 'child_process'

const srcDaemon = path.resolve(__dirname, '..')

function copyDaemon(dest: string) {
  fs.mkdirSync(dest, { recursive: true })
  for (const entry of fs.readdirSync(srcDaemon, { withFileTypes: true })) {
    if (entry.name === 'node_modules' || entry.name === '.git') continue
    const from = path.join(srcDaemon, entry.name)
    const to = path.join(dest, entry.name)
    if (entry.isDirectory()) {
      fs.cpSync(from, to, {
        recursive: true,
        filter: (src) => {
          const base = path.basename(src)
          if (base === 'node_modules' || base === '.git') return false
          // Skip a stray compiled .js sitting next to its .ts source (see CLAUDE.md's
          // hard-won fact) — the copy must exercise fresh .ts, not a stale build artifact.
          if (src.endsWith('.js') && fs.existsSync(src.replace(/\.js$/, '.ts'))) return false
          return true
        },
      })
    } else if (!(entry.name.endsWith('.js') && fs.existsSync(from.replace(/\.js$/, '.ts')))) {
      fs.copyFileSync(from, to)
    }
  }
}

const work = fs.mkdtempSync(path.join(os.tmpdir(), 'znxr-fresh-clone-'))
let pass = 0, fail = 0
function check(ok: boolean, label: string) {
  console.log(`${ok ? 'PASS' : 'FAIL'}  ${label}`)
  ok ? pass++ : fail++
}

try {
  const dest = path.join(work, 'daemon')
  copyDaemon(dest)
  check(!fs.existsSync(path.join(dest, 'node_modules')), 'copy has no node_modules — mirrors a fresh clone')

  // Headless runners commonly omit TERM. Exercise that exact environment so a
  // presentation-only `clear` can never prevent the security proof from running.
  const { TERM: _ignoredTerm, ...headlessEnv } = process.env
  const r = spawnSync('bash', ['demo/zenux-demo.sh'], {
    cwd: dest,
    encoding: 'utf8',
    timeout: 120_000,
    env: { ...headlessEnv, DEMO_SPEED: '0' },
    stdio: ['ignore', 'pipe', 'pipe'],
  })

  const output = `${r.stdout || ''}${r.stderr || ''}`
  check(r.status === 0, `zenux-demo.sh exits clean on a fresh clone (status=${r.status})`)
  check(!/TERM environment variable not set/.test(output), 'headless demo does not invoke clear without TERM (#271)')
  check(!/No such file or directory/.test(output), 'no raw bash "No such file" crash')
  check(/the real key never reached the agent/.test(output), 'demo reaches its payoff line (tokenization proof ran)')
} finally {
  fs.rmSync(work, { recursive: true, force: true })
}

console.log(`\n${pass}/${pass + fail} passed`)
process.exit(fail === 0 ? 0 : 1)
