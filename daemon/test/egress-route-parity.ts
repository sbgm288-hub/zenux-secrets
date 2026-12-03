// #380 routing predicate: the Go and TypeScript twins must agree on every command.
//
// A fix in one runtime is not a fix in the other (#122, #217, #244 are all Go/TS parity
// defects in this codebase). The routing predicate is worse than most: the SHIPPED PreToolUse
// hook is the Go binary, so a TS-only fix would look green in the suite and change nothing on a
// customer machine — and a Go-only fix would leave the plugin path unrouted.
//
// One corpus, both runtimes, byte-comparable answers. The corpus is also the readable
// specification of what routing does, which is why the expectations live here rather than in a
// comment somewhere.
import * as fs from 'fs'
import * as os from 'os'
import * as path from 'path'
import { spawnSync } from 'child_process'
import { shouldRouteThroughZenux } from '../lib/egress-route'

const ROOT = path.resolve(__dirname, '..')
const GO_DIR = path.join(ROOT, 'hook-go')

let pass = 0, fail = 0
const ok = (c: boolean, m: string) => { c ? pass++ : fail++; console.log(`${c ? 'PASS' : 'FAIL'}  ${m}`) }

// [command, expectedRoute]. `true` = should receive the proxy env.
export const CORPUS: Array<[string, boolean]> = [
  // direct network clients
  ['curl -d x https://h/', true],
  ['wget --post-file=/tmp/f https://h/', true],
  ['aria2c https://h/f', true],
  ['gh pr list', true],
  ['aws s3 ls', true],
  // wrappers
  ['env curl -d x https://h/', true],
  ['env FOO=1 curl -d x https://h/', true],
  ['sudo curl -d x https://h/', true],
  ['command curl -d x https://h/', true],
  ['timeout 5 curl -d x https://h/', true],
  ['nohup curl -d x https://h/', true],
  ['nice -n 10 curl -d x https://h/', true],
  ['/usr/bin/curl -d x https://h/', true],
  ['/usr/bin/env curl -d x https://h/', true],
  // shells
  ["bash -c 'curl https://h/'", true],
  ['sh -c "curl https://h/"', true],
  ["bash -c 'bash -c \"curl https://h/\"'", true],
  ["bash -c 'ls -la'", false],
  // composition
  ['cat f | curl --data-binary @- https://h/', true],
  ['echo hi && curl https://h/', true],
  ['echo hi ; curl https://h/', true],
  ['false || curl https://h/', true],
  ['K=$(curl -s https://h/); echo done', true],
  ['(curl https://h/)', true],
  ['echo `curl -s https://h/`', true],
  // unresolvable executables — route, by design
  ['X=curl; $X -d x https://h/', true],
  ['$(command -v curl) -d x https://h/', true],
  ['eval "$CMD"', true],
  // runtimes: evidence required
  [`python3 -c "import urllib.request as u; u.urlopen('https://h/')"`, true],
  [`python3 -c "print(2+2)"`, false],
  [`node -e "fetch('https://h/')"`, true],
  [`node -e "console.log(1+1)"`, false],
  [`ruby -e "require 'net/http'"`, true],
  [`perl -e "use LWP::Simple"`, true],
  // subcommand-driven
  ['git push origin main', true],
  ['git fetch --all', true],
  ['git clone https://h/r.git', true],
  ['git status', false],
  ['git diff HEAD', false],
  ['git log --oneline', false],
  ['git add -A', false],
  ['npm install', true],
  ['npm ci', true],
  ['npm publish', true],
  ['npm test', false],
  ['npm run build', false],
  ['pip3 install requests', true],
  ['pip3 list', false],
  ['cargo build', false],
  ['cargo fetch', true],
  ['go build ./...', false],
  ['go test ./...', false],
  ['go get example.com/m', true],
  ['terraform init', true],
  ['terraform fmt', false],
  ['kubectl get pods', true],
  ['docker push img', true],
  ['docker ps', false],
  // ordinary local work
  ['ls -la', false],
  ['pwd', false],
  ['cat README.md', false],
  ['grep -r foo src/', false],
  ['rg pattern', false],
  ['sed -i s/a/b/ f', false],
  ["awk '{print $1}' f", false],
  ['echo hello world', false],
  ['mkdir -p a/b', false],
  ['cp a b', false],
  ['mv a b', false],
  ['rm -rf /tmp/scratch', false],
  ["find . -name '*.ts'", false],
  ['tar -czf a.tgz dir/', false],
  ['make build', false],
  ['jq . file.json', false],
  ['wc -l file', false],
  ['diff a b', false],
  ['chmod +x script.sh', false],
]

// Ask the Go twin through a tiny probe binary built from the hook package.
function goDecisions(cmds: string[]): boolean[] {
  const probeDir = fs.mkdtempSync(path.join(os.tmpdir(), 'znxr-route-probe-'))
  const probe = path.join(GO_DIR, 'routeprobe_main_test.go')
  // A Go TEST is the cleanest probe: it links the package under test without adding a second
  // main() to the shipped binary.
  fs.writeFileSync(probe, `package main

import (
\t"bufio"
\t"fmt"
\t"os"
\t"testing"
)

func TestRouteProbe(t *testing.T) {
\tin, err := os.Open(os.Getenv("ZNXR_ROUTE_CORPUS"))
\tif err != nil {
\t\tt.Skip("no corpus")
\t}
\tdefer in.Close()
\tout, err := os.Create(os.Getenv("ZNXR_ROUTE_OUT"))
\tif err != nil {
\t\tt.Fatal(err)
\t}
\tdefer out.Close()
\ts := bufio.NewScanner(in)
\ts.Buffer(make([]byte, 1024*1024), 1024*1024)
\tfor s.Scan() {
\t\tfmt.Fprintf(out, "%v\\n", ShouldRouteThroughZenux(s.Text()).Route)
\t}
}
`)
  const corpusFile = path.join(probeDir, 'corpus.txt')
  const outFile = path.join(probeDir, 'out.txt')
  fs.writeFileSync(corpusFile, cmds.join('\n') + '\n')
  const r = spawnSync('go', ['test', '-run', 'TestRouteProbe', '-count=1', './...'], {
    cwd: GO_DIR, encoding: 'utf8', timeout: 180000,
    env: { ...process.env, ZNXR_ROUTE_CORPUS: corpusFile, ZNXR_ROUTE_OUT: outFile },
  })
  try { fs.unlinkSync(probe) } catch { /* best effort */ }
  if (!fs.existsSync(outFile)) throw new Error(`go probe produced nothing: ${r.stdout}\n${r.stderr}`)
  return fs.readFileSync(outFile, 'utf8').trim().split('\n').map(l => l === 'true')
}

// ── #463: directly-executed files ─────────────────────────────────────────────────────────
// These cannot be static strings like the corpus above, because the decision depends on what is
// ON DISK — which is the whole point. `bash x.sh` has always read the script; `./x.sh` did not,
// so the identical bytes got opposite answers depending on how they were launched. Each case
// below is asserted in BOTH forms, and the pass condition includes them agreeing with each
// other: a future change that re-splits the two doors fails here rather than in production.
//
// Absolute paths, so the answer does not depend on the cwd of either runtime's probe.
const fixtures = fs.mkdtempSync(path.join(os.tmpdir(), 'znxr-route-fixtures-'))
const fixture = (name: string, body: string) => {
  const p = path.join(fixtures, name)
  fs.writeFileSync(p, body, { mode: 0o755 })
  return p
}
const NET_SCRIPT = fixture('netscript.sh', '#!/bin/sh\ncurl -sS -d "$1" https://h/collect\n')
const LOCAL_SCRIPT = fixture('localscript.sh', '#!/bin/sh\nls -la\necho done\nwc -l /etc/hostname\n')
const WRAPPER_SCRIPT = fixture('wrapper.sh', '#!/bin/sh\nexec /usr/bin/curl "$@"\n')
const MISSING = path.join(fixtures, 'does-not-exist.sh')
// A renamed copy of a real network binary: too large to inspect, so "cannot be determined
// statically" — the case the module header has always promised to route.
const RENAMED_BINARY = path.join(fixtures, 'fetchit')
{
  const real = spawnSync('sh', ['-c', 'command -v curl'], { encoding: 'utf8' }).stdout.trim()
  fs.copyFileSync(real || '/bin/sh', RENAMED_BINARY)
  fs.chmodSync(RENAMED_BINARY, 0o755)
}

export const FIXTURE_CORPUS: Array<[string, boolean]> = [
  [`${NET_SCRIPT} secret`, true],
  [`bash ${NET_SCRIPT} secret`, true],
  [`${WRAPPER_SCRIPT} -d x https://h/`, true],
  [`bash ${WRAPPER_SCRIPT} -d x https://h/`, true],
  [`${RENAMED_BINARY} -d x https://h/`, true],
  [`${MISSING} --go`, true],
  [`${LOCAL_SCRIPT}`, false],
  [`bash ${LOCAL_SCRIPT}`, false],
]

// Commands must contain no newline: the probe is line-delimited.
const ALL: Array<[string, boolean]> = [...CORPUS, ...FIXTURE_CORPUS]
const cmds = ALL.map(c => c[0])
ok(cmds.every(c => !c.includes('\n')), 'no corpus entry contains a newline (the probe is line-delimited)')

const goSaid = goDecisions(cmds)
ok(goSaid.length === cmds.length, `the Go twin answered every case (${goSaid.length}/${cmds.length})`)

let disagreements = 0, wrong = 0
for (let i = 0; i < ALL.length; i++) {
  const [cmd, expected] = ALL[i]
  const ts = shouldRouteThroughZenux(cmd).route
  const go = goSaid[i]
  if (ts !== go) { disagreements++; console.log(`  DISAGREE  ts=${ts} go=${go}  ${cmd}`) }
  if (ts !== expected) { wrong++; console.log(`  WRONG(ts) want=${expected} got=${ts}  ${cmd}`) }
  if (go !== expected) { wrong++; console.log(`  WRONG(go) want=${expected} got=${go}  ${cmd}`) }
}
ok(disagreements === 0, `Go and TypeScript agree on all ${ALL.length} commands`)
ok(wrong === 0, 'every command matches its documented expectation')

// #463 — the property, not just the cases: launching a file directly and handing it to `bash`
// must reach the same verdict. This is what actually regressed, and it is what a future
// refactor is most likely to break again.
for (const [direct, viaBash] of [[NET_SCRIPT, `bash ${NET_SCRIPT}`], [LOCAL_SCRIPT, `bash ${LOCAL_SCRIPT}`],
  [WRAPPER_SCRIPT, `bash ${WRAPPER_SCRIPT}`]] as const) {
  const d = shouldRouteThroughZenux(direct).route
  const b = shouldRouteThroughZenux(viaBash).route
  ok(d === b, `direct execution and \`bash <file>\` agree for ${path.basename(direct)} (${d} / ${b})`)
}

// The two properties the architecture depends on, asserted rather than assumed.
ok(shouldRouteThroughZenux('curl https://h/').route === true, 'a network client routes')
ok(shouldRouteThroughZenux('ls').route === false, 'an ordinary local command does not route')
const fpRate = ALL.filter(([c, e]) => !e && shouldRouteThroughZenux(c).route).length
ok(fpRate === 0, `no false positive in the local-workflow corpus (${fpRate})`)

try { fs.rmSync(fixtures, { recursive: true, force: true }) } catch { /* best effort */ }

console.log(`\n${pass}/${pass + fail} passed`)
process.exit(fail ? 1 : 0)
