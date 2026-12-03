// Guards #189 + #198.
//
// #189: the live-dashboard page must never attempt ws://localhost:14323 on a public https
// origin — the browser silently blocks that connection (mixed content + Private Network
// Access), and the old code retried it every 3s forever with no explanation. On http (the
// daemon serving it locally) it must still connect.
//
// #198 moved that dashboard OFF `/`: apps/installer/index.html is now the landing page a
// prospect actually lands on, and the dashboard mockup lives at demo-dashboard.html. So the
// protocol-sensitivity test follows the dashboard to its new filename, and the landing gets
// a stricter guard of its own: it must not open a WebSocket on ANY protocol, because a
// landing page has no local daemon to talk to and #189 must be structurally impossible there.
//
// Hermetic: no browser, no network. Extracts a page's inline <script> and runs it in a vm
// sandbox with stubbed document/location/WebSocket, once per protocol.
import * as fs from 'fs'
import * as path from 'path'
import * as vm from 'vm'

const installerDir = path.resolve(__dirname, '..', '..', 'apps', 'installer')
const dashboardHtml = path.join(installerDir, 'demo-dashboard.html')
const landingHtml = path.join(installerDir, 'index.html')

// Returns null when the page carries no inline script at all. That is not an error and not a
// skip: a page with nothing to run cannot open a WebSocket, which is the STRONGEST form of the
// guarantee this file exists to enforce (#228). The caller asserts it textually instead of
// running a sandbox, so the case still costs a real assertion — an unasserted "pass" is the
// #226 failure mode and is worse than a crash.
function extractScript(file: string): string | null {
  const m = fs.readFileSync(file, 'utf8').match(/<script>([\s\S]*?)<\/script>/)
  return m ? m[1] : null
}

function fakeElement(): any {
  return {
    _text: '',
    _html: '',
    _children: [] as any[],
    classList: { add() {}, remove() {} },
    set textContent(v: string) { this._text = v },
    get textContent() { return this._text },
    set innerHTML(v: string) { this._html = v },
    get innerHTML() { return this._html },
    setAttribute() {},
    appendChild(c: any) { this._children.push(c); return c },
    querySelector() { return null },
  }
}

// A `.cmd` block shaped like the real one: a <code> child and no button yet. The landing's
// copy-button script (#260) walks these, so returning an empty list would let the loop body
// go unexecuted and the page could ship a script that throws on first paint while this test
// still passed. Give it something real to walk.
function fakeCmdBlock(): any {
  const code = fakeElement()
  code._text = 'curl -fsSL https://zenux-secrets.vercel.app/zenux-cli.sh | bash'
  const box = fakeElement()
  box.querySelector = (sel: string) => (sel === 'code' ? code : null)
  return box
}

// Runs the extracted script with `location.protocol` set as given. Returns whether the
// script constructed a WebSocket during synchronous init (connect() is called eagerly,
// so this settles before the script's top-level code finishes running), and whether the
// file had an inline script at all — the caller picks a different assertion for a page with
// no script, so `hasScript` is part of the contract, not a debug field.
function run(file: string, protocol: 'http:' | 'https:'): { wsConstructed: boolean; hasScript: boolean } {
  const elements: Record<string, any> = {}
  const document = {
    getElementById(id: string) {
      if (!elements[id]) elements[id] = fakeElement()
      return elements[id]
    },
    querySelectorAll(sel: string) { return sel === '.cmd' ? [fakeCmdBlock()] : [] },
    createElement() { return fakeElement() },
    createRange() { return { selectNodeContents() {} } },
  }

  let wsConstructed = false
  class FakeWebSocket {
    onopen: any; onmessage: any; onclose: any; onerror: any
    constructor(_url: string) { wsConstructed = true }
    close() {}
  }

  const sandbox: Record<string, any> = {
    document,
    location: { protocol },
    WebSocket: FakeWebSocket,
    console,
    Date,
    Math,
    JSON,
    Set,
    Object,
    Array,
    navigator: { clipboard: { writeText: async () => {} } },
    getSelection: () => ({ removeAllRanges() {}, addRange() {} }),
    // no-op timers: we only care about the synchronous WebSocket construction, not the
    // retry loop, and real timers would leak past the test.
    setTimeout: () => 0,
    setInterval: () => 0,
    clearTimeout: () => {},
    clearInterval: () => {},
  }
  const script = extractScript(file)
  if (script === null) return { wsConstructed: false, hasScript: false }
  vm.createContext(sandbox)
  vm.runInContext(script, sandbox, { filename: `${path.basename(file)}-inline-script` })

  return { wsConstructed, hasScript: true }
}

// The no-script case, asserted rather than assumed: prove the file really cannot reach a socket
// by any route, not just that vm found nothing to execute.
function provablyScriptless(file: string): boolean {
  const src = fs.readFileSync(file, 'utf8')
  return !/<script/i.test(src) && !/WebSocket|wss?:\/\//i.test(src)
}

let pass = 0, fail = 0
function check(ok: boolean, label: string) {
  console.log(`${ok ? 'PASS' : 'FAIL'}  ${label}`)
  ok ? pass++ : fail++
}

// #189 — the dashboard page, wherever it is served from.
check(run(dashboardHtml, 'https:').wsConstructed === false, 'dashboard on https origin: never attempts ws://localhost')
check(run(dashboardHtml, 'http:').wsConstructed === true, 'dashboard on http origin (daemon-served): still connects over WebSocket')

// #198 — the landing page must be structurally incapable of the #189 bug.
// Two shapes satisfy that. If the page has an inline script, run it under both protocols and
// require that it never constructs a socket. If it has none (#221 removed the orphaned script),
// require that the file mentions no WebSocket and no ws:// by any spelling — then there is no
// code path to gate, which is stricter than gating one.
if (run(landingHtml, 'https:').hasScript) {
  check(run(landingHtml, 'https:').wsConstructed === false, 'landing on https origin: never opens a WebSocket')
  check(run(landingHtml, 'http:').wsConstructed === false, 'landing on http origin: never opens a WebSocket either')
} else {
  check(provablyScriptless(landingHtml), 'landing has no script and no WebSocket reference — #189 structurally impossible')
}

// The landing must also carry the one thing a first-time visitor needs. #198's whole point
// was that the old page shipped a dashboard mockup with no way to actually install anything.
const landingSrc = fs.readFileSync(landingHtml, 'utf8')
check(/zenux-cli\.sh/.test(landingSrc) && /curl/.test(landingSrc), 'landing shows the install command')

// #260: every command the landing tells a user to type must be one the installer actually
// puts on PATH. The page shipped `znxr-restore --list` for months — a binary that exists
// nowhere, offered as the fix for the exact failure (#196, a tokenized .env 401ing the
// user's own app) most likely to end a trial. The connector installs ONE thing on PATH
// (znxr-connect.ts: ~/.local/bin/zenux), so `zenux <sub>` is the only shape that can work,
// and the subcommands come from the dispatcher that ships in the tarball.
const dispatcher = fs.readFileSync(path.join(installerDir, 'zenux'), 'utf8')
const subcommands = new Set(
  [...dispatcher.matchAll(/^\s{2}([a-z|-]+)\)/gm)].flatMap(m => m[1].split('|')))

const steps = [...landingSrc.matchAll(/<code class="s-c">([^<]+)<\/code>/g)].map(m => m[1].trim())
check(steps.length > 0, 'landing names at least one command to run')

for (const step of steps) {
  if (step === 'nothing') continue          // the deliberate "there is no command" step
  const [bin, sub] = step.split(/\s+/)
  if (bin === 'zenux') {
    check(subcommands.has(sub), `landing's "${step}" is a real subcommand of the shipped zenux dispatcher`)
  } else {
    check(false, `landing tells the user to run "${bin}", which the installer never puts on PATH — only \`zenux\` is`)
  }
}

console.log(`\n${pass}/${pass + fail} passed`)
process.exit(fail === 0 ? 0 : 1)
