// #380 — selective egress routing.
//
// ARCHITECTURE, stated up front because it is the thing most easily misread:
//
//     ROUTING IS NOT THE SECURITY BOUNDARY. #379 IS.
//
// The only question this module answers is "should this command receive the Zenux proxy
// environment?". A `true` does NOT mean the command is malicious, that a secret exists, or that
// anything should be blocked; a `false` does NOT mean the command is safe. Inspection and
// enforcement belong entirely to lib/egress-scan.ts at the proxy. That separation is what makes
// a routing false negative degrade to "today's behaviour" rather than to a false sense of
// safety, and it is why this file is allowed to be a heuristic at all.
//
// The failure modes are asymmetric, deliberately:
//   - route something that turns out to be local -> one proxied request, no user-visible change
//   - fail to route something risky              -> the #379 boundary is never reached
// so when the executable cannot be determined statically, this routes.
//
// It is NOT a shell parser and must never become one. It finds the executable word of each
// simple command, unwraps the wrappers people actually use, and looks it up.

import * as fs from 'fs'

export interface RouteDecision { route: boolean; reason: string }

// Clients whose entire purpose is an outbound request.
const NET_ALWAYS = new Set([
  'curl', 'wget', 'http', 'https', 'httpie', 'aria2c', 'lwp-request', 'lwp-download',
  'gh', 'aws', 'gcloud', 'az', 'doctl', 'heroku', 'vercel', 'netlify', 'wrangler',
])

// `npx <tool>` fetches the package ONLY when it is not already installed. `npx tsc --noEmit` is
// one of the most common commands in this very repo, and routing it every time is a false
// positive a developer would notice. So resolve it the way npx does: a local
// node_modules/.bin/<tool> means no fetch, and no fetch means no reason to route.
const PACKAGE_RUNNERS = new Set(['npx', 'pnpx', 'bunx', 'yarn dlx', 'pnpm dlx'])

// Runtimes that CAN reach the network but usually do not. Routed only on evidence.
const RUNTIMES = new Set(['python', 'python2', 'python3', 'node', 'deno', 'bun', 'ruby', 'perl', 'php'])

const NET_TOKENS = [
  'urllib', 'requests', 'httpx', 'aiohttp', 'http.client', 'urlopen', 'boto3', 'smtplib', 'ftplib',
  'fetch(', 'require("http', "require('http", 'node-fetch', 'axios', 'undici', 'xmlhttprequest',
  'https.request', 'http.request', 'https.get', 'http.get',
  // Ruby writes both `Net::HTTP` and `require 'net/http'`; matching only the `::` form missed
  // the require, which is the far more common way it appears in a one-liner.
  'net::http', 'net/http', 'open-uri', 'httparty', 'lwp', 'http::', 'io::socket', 'curl_init',
  'file_get_contents', 'fsockopen', 'curl_exec',
  'socket', 'http://', 'https://',
  // #463 — the bare client names. A script whose body is `exec /usr/bin/curl "$@"` names no
  // library and no URL, so every token above missed it: the wrapper was invisible to the file
  // inspection on BOTH the `bash wrapper.sh` path and the direct-execution path added below.
  // These four are unambiguous — nothing is called `aria2c` by accident — and the cost of the
  // one false positive they can cause (a script that merely mentions curl in a comment) is a
  // single proxied request, which is the trade this whole module is built around.
  'curl', 'wget', 'aria2c', 'httpie',
]

// Subcommand-driven tools: the binary alone says nothing, the verb decides.
const BY_SUBCOMMAND: Record<string, string[]> = {
  git:       ['clone', 'fetch', 'pull', 'push', 'remote', 'ls-remote', 'submodule', 'send-email'],
  npm:       ['install', 'i', 'ci', 'add', 'publish', 'audit', 'update', 'up', 'outdated', 'dedupe', 'login', 'adduser', 'view', 'search', 'pack', 'exec', 'create', 'link'],
  yarn:      ['install', 'add', 'up', 'upgrade', 'publish', 'audit', 'dlx', 'create'],
  pnpm:      ['install', 'i', 'add', 'update', 'publish', 'audit', 'dlx', 'create', 'fetch'],
  pip:       ['install', 'download', 'wheel', 'search'],
  pip3:      ['install', 'download', 'wheel', 'search'],
  cargo:     ['fetch', 'publish', 'install', 'update', 'add', 'search', 'login', 'yank'],
  go:        ['get', 'install', 'mod'],
  kubectl:   ['get', 'apply', 'delete', 'describe', 'logs', 'exec', 'port-forward', 'create', 'patch', 'rollout', 'scale', 'top', 'cp', 'attach', 'proxy'],
  terraform: ['init', 'apply', 'plan', 'refresh', 'providers', 'import', 'destroy'],
  docker:    ['push', 'pull', 'login', 'search'],
  helm:      ['install', 'upgrade', 'repo', 'pull', 'search'],
  brew:      ['install', 'update', 'upgrade', 'fetch'],
  apt:       ['update', 'install', 'upgrade'],
  'apt-get': ['update', 'install', 'upgrade'],
}

// Wrappers that stand in front of the real executable. Each entry says how to skip its own
// options so the NEXT word is the thing actually being run.
const WRAPPERS: Record<string, { valueFlags: string[]; skipFirstOperand?: boolean }> = {
  env:         { valueFlags: ['-u', '--unset', '-C', '--chdir', '-S', '--split-string'] },
  sudo:        { valueFlags: ['-u', '--user', '-g', '--group', '-p', '--prompt', '-C', '-h', '--host', '-U', '-r', '--role', '-t', '--type'] },
  command:     { valueFlags: [] },
  exec:        { valueFlags: ['-a'] },
  builtin:     { valueFlags: [] },
  nohup:       { valueFlags: [] },
  setsid:      { valueFlags: [] },
  stdbuf:      { valueFlags: ['-i', '-o', '-e'] },
  ionice:      { valueFlags: ['-c', '-n', '-p'] },
  nice:        { valueFlags: ['-n', '--adjustment'] },
  timeout:     { valueFlags: ['-s', '--signal', '-k', '--kill-after'], skipFirstOperand: true },
  xargs:       { valueFlags: ['-I', '-n', '-P', '-d', '-a', '-E', '-s'] },
  watch:       { valueFlags: ['-n', '--interval'] },
  proxychains: { valueFlags: ['-f'] },
}

// Shells whose `-c` argument is another command line to be examined.
const SHELLS = new Set(['sh', 'bash', 'zsh', 'dash', 'ksh', 'busybox'])

const MAX_SCRIPT_BYTES = 256 * 1024
const MAX_DEPTH = 6

function basename(word: string): string {
  const unquoted = word.replace(/^['"]|['"]$/g, '')
  const slash = unquoted.lastIndexOf('/')
  return slash === -1 ? unquoted : unquoted.slice(slash + 1)
}

// Split a command line into words, honouring quotes just enough to keep an argument together.
// Not a shell lexer: it expands nothing, and must not try to.
function words(text: string): string[] {
  const out: string[] = []
  let cur = ''
  let quote: string | null = null
  for (let i = 0; i < text.length; i++) {
    const c = text[i]
    if (quote) { if (c === quote) quote = null; else cur += c; continue }
    if (c === '"' || c === "'") { quote = c; continue }
    if (/\s/.test(c)) { if (cur) { out.push(cur); cur = '' } continue }
    cur += c
  }
  if (cur) out.push(cur)
  return out
}

// Split into simple commands on the operators that start a new one. Quote-aware, so a `;` or
// `|` inside a quoted argument does not split.
function simpleCommands(text: string): string[] {
  const out: string[] = []
  let cur = ''
  let quote: string | null = null
  let depth = 0
  for (let i = 0; i < text.length; i++) {
    const c = text[i]
    if (quote) { cur += c; if (c === quote) quote = null; continue }
    if (c === '"' || c === "'") { quote = c; cur += c; continue }
    if (c === '(') { depth++; cur += c; continue }
    if (c === ')') { depth = Math.max(0, depth - 1); cur += c; continue }
    if (depth === 0 && (c === ';' || c === '|' || c === '&' || c === '\n')) {
      if (cur.trim()) out.push(cur)
      cur = ''
      if ((c === '|' || c === '&') && text[i + 1] === c) i++
      continue
    }
    cur += c
  }
  if (cur.trim()) out.push(cur)
  return out
}

// Every `$( … )` and backtick body, so `X=$(curl …)` is examined too.
function substitutions(text: string): string[] {
  const out: string[] = []
  for (let i = 0; i < text.length; i++) {
    if (text[i] === '$' && text[i + 1] === '(') {
      let depth = 1, j = i + 2
      while (j < text.length && depth > 0) {
        if (text[j] === '(') depth++
        else if (text[j] === ')') depth--
        j++
      }
      out.push(text.slice(i + 2, j - 1)); i = j - 1
    } else if (text[i] === '`') {
      const end = text.indexOf('`', i + 1)
      if (end === -1) break
      out.push(text.slice(i + 1, end)); i = end
    }
  }
  return out
}

function looksNetworky(text: string): boolean {
  const lower = text.toLowerCase()
  return NET_TOKENS.some(t => lower.includes(t))
}

// A runtime given a script FILE tells us nothing by itself. Read the script when we can — it is
// cheap, deterministic, and it is what keeps `python3 local_math.py` off the proxy while
// `python3 upload.py` goes on it. Unreadable or oversized means unknown, and unknown routes.
// Does the project already have this tool installed? Same question npx asks before fetching.
function localBinExists(tool: string): boolean {
  try { return fs.statSync(`node_modules/.bin/${tool.replace(/^['"]|['"]$/g, '')}`).isFile() }
  catch { return false }
}

function scriptLooksNetworky(pathArg: string): boolean {
  try {
    const st = fs.statSync(pathArg)
    if (!st.isFile() || st.size > MAX_SCRIPT_BYTES) return true
    return looksNetworky(fs.readFileSync(pathArg, 'utf8'))
  } catch { return true }
}

function decideSimple(cmd: string, depth: number): RouteDecision {
  let w = words(cmd)
  while (w.length && /^[A-Za-z_][A-Za-z0-9_]*=/.test(w[0])) w = w.slice(1)
  if (!w.length) return { route: false, reason: '' }

  let guard = 0
  while (w.length && guard++ < 12) {
    const wrap = WRAPPERS[basename(w[0])]
    if (!wrap) break
    let i = 1
    while (i < w.length) {
      const a = w[i]
      if (a === '--') { i++; break }
      if (wrap.valueFlags.includes(a)) { i += 2; continue }
      if (a.startsWith('-')) { i++; continue }
      if (/^[A-Za-z_][A-Za-z0-9_]*=/.test(a)) { i++; continue }
      break
    }
    if (wrap.skipFirstOperand && i < w.length && /^[0-9]/.test(w[i])) i++
    w = w.slice(i)
    if (!w.length) return { route: false, reason: '' }
  }

  const raw = w[0]
  const exe = basename(raw)

  // An executable we cannot resolve statically: `$X`, `$(command -v curl)`, an empty expansion.
  // Route. This is the deliberate conservative edge — see the header.
  if (/[$`]/.test(raw)) {
    return { route: true, reason: `executable is a shell expansion (${raw.slice(0, 24)}) and cannot be resolved statically` }
  }

  if (SHELLS.has(exe)) {
    if (depth >= MAX_DEPTH) return { route: true, reason: 'nested shell deeper than the inspection budget' }
    const ci = w.findIndex(a => a === '-c')
    if (ci !== -1) {
      // The -c argument is missing because it WAS a command substitution and the caller stripped
      // it: `bash -c "$(… | base64 -d)"`. The program is built at runtime and cannot be read, so
      // this is the same unresolvable case as `$X` — route.
      // Blank, not merely absent: stripping `"$(…)"` leaves the quoted whitespace behind.
      if (!w[ci + 1] || !w[ci + 1].trim()) {
        return { route: true, reason: `${exe} -c program is built at runtime and cannot be resolved statically` }
      }
      const inner = decide(w[ci + 1], depth + 1)
      return inner.route ? { route: true, reason: `${exe} -c: ${inner.reason}` } : { route: false, reason: '' }
    }
    const operand = w.slice(1).find(a => !a.startsWith('-'))
    if (operand) {
      return scriptLooksNetworky(operand)
        ? { route: true, reason: `${exe} runs ${operand}, which reads as network-capable` }
        : { route: false, reason: '' }
    }
    return { route: false, reason: '' }
  }

  if (exe === 'eval') return { route: true, reason: 'eval builds its command at runtime and cannot be resolved statically' }

  if (NET_ALWAYS.has(exe)) return { route: true, reason: `${exe} is an outbound network client` }

  if (PACKAGE_RUNNERS.has(exe)) {
    const tool = w.slice(1).find(a => !a.startsWith('-'))
    if (tool && localBinExists(tool)) return { route: false, reason: '' }
    return { route: true, reason: `${exe} ${tool || ''} may fetch a package before running it`.trim() }
  }

  const verbs = BY_SUBCOMMAND[exe]
  if (verbs) {
    const verb = w.slice(1).find(a => !a.startsWith('-'))
    return verb && verbs.includes(verb)
      ? { route: true, reason: `${exe} ${verb} contacts the network` }
      : { route: false, reason: '' }
  }

  if (RUNTIMES.has(exe)) {
    const inline = w.findIndex(a => a === '-c' || a === '-e' || a === '--eval' || a === '--print')
    if (inline !== -1 && w[inline + 1]) {
      return looksNetworky(w[inline + 1])
        ? { route: true, reason: `${exe} inline source references the network` }
        : { route: false, reason: '' }
    }
    const script = w.slice(1).find(a => !a.startsWith('-'))
    if (script) {
      return scriptLooksNetworky(script)
        ? { route: true, reason: `${exe} runs ${script}, which reads as network-capable` }
        : { route: false, reason: '' }
    }
    return { route: true, reason: `${exe} reads its program from stdin and cannot be inspected` }
  }

  // #463 — a file executed DIRECTLY is inspected exactly as `bash <file>` inspects it.
  //
  // `bash x.sh` read the script and routed on what it found. `./x.sh` — the same bytes, run the
  // way anyone actually runs them — fell through to this final `route: false` and was never
  // inspected at all. Measured: write a curl into a file, chmod +x, execute it, and the
  // credential reached its destination; put `bash` in front of the identical line and it was
  // refused. The asymmetry was the defect, not the heuristic, so the fix is to route the same
  // predicate through both doors rather than to invent a second one. Unreadable, oversized and
  // compiled files already resolve to "cannot be determined statically", which is exactly the
  // case the header promises to route — and it is what catches a renamed copy of curl.
  //
  // Scoped to an executable written as a PATH, because the separator is what distinguishes an
  // ad-hoc program in the working tree from a system command name. Bare names keep today's
  // answer, so `ls`, `make build` and `jq` stay off the proxy: resolving those through PATH
  // would make routing depend on which tools a given machine happens to have installed, and the
  // corpus in egress-route-parity.ts is meant to be a specification, not a description of one
  // developer's laptop.
  //
  // Residual, stated rather than hidden: a shim invoked by BARE name (`fetchit …`, found via a
  // poisoned PATH) is still not routed. Per the header, a routing miss degrades to "unmediated,
  // as before" — never to a false pass.
  if (raw.includes('/')) {
    return scriptLooksNetworky(raw)
      ? { route: true, reason: `${raw} is executed directly and reads as network-capable` }
      : { route: false, reason: '' }
  }

  return { route: false, reason: '' }
}

export function decide(command: string, depth = 0): RouteDecision {
  if (depth > MAX_DEPTH) return { route: true, reason: 'command nested deeper than the inspection budget' }

  // Brace and paren groups are examined against the WHOLE command first. `f(){ curl …; }; f`
  // splits on the `;` inside the body, so by the time the segments exist the group is in
  // pieces and its first word is the function name, which says nothing.
  if (depth < MAX_DEPTH) {
    for (const re of [/\{([^]*)\}/, /\(([^]*)\)/]) {
      const m = command.match(re)
      if (m && m[1] && m[1].trim() && m[1] !== command) {
        const inner = decide(m[1], depth + 1)
        if (inner.route) return { route: true, reason: `group: ${inner.reason}` }
      }
    }
  }

  for (const seg of simpleCommands(command)) {
    // The segment with substitutions removed: its own executable.
    const stripped = seg.replace(/\$\([^]*?\)/g, ' ').replace(/`[^`]*`/g, ' ')
    const d = decideSimple(stripped, depth)
    if (d.route) return d
    // …and each substitution body is a command line in its own right.
    for (const s of substitutions(seg)) {
      const inner = decide(s, depth + 1)
      if (inner.route) return { route: true, reason: `command substitution: ${inner.reason}` }
    }
    const sub = seg.match(/\(([^]*)\)/)
    if (sub && sub[1] && sub[1] !== seg) {
      const inner = decide(sub[1], depth + 1)
      if (inner.route) return { route: true, reason: `subshell: ${inner.reason}` }
    }
    // A brace group is the body of `f(){ … }` and of `{ …; }` — the command lives inside it and
    // the segment's own first word is the function name, which says nothing.
    const grp = seg.match(/\{([^]*)\}/)
    if (grp && grp[1] && grp[1] !== seg) {
      const inner = decide(grp[1], depth + 1)
      if (inner.route) return { route: true, reason: `group: ${inner.reason}` }
    }
  }
  return { route: false, reason: '' }
}

// The public name, phrased as the question it actually answers.
export function shouldRouteThroughZenux(command: string): RouteDecision {
  try { return decide(command, 0) } catch {
    // A predicate fault must not decide security either way. Route: the boundary inspects.
    return { route: true, reason: 'routing predicate faulted; routing so the egress boundary still applies' }
  }
}
