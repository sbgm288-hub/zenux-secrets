// Shared test helpers. Each tranche exports run(): Checker so the runner (run.ts)
// can aggregate results and print one scorecard instead of each file exiting on its own.

export const j = (...p: string[]) => p.join('')

export class Checker {
  pass = 0
  fail = 0          // HARD failures — these fail the build/gate
  soft = 0          // informational findings (known gaps, expected evasions)
  lines: string[] = []

  // A hard assertion: a false here fails the suite.
  ok(cond: boolean, msg: string): boolean {
    cond ? this.pass++ : this.fail++
    this.lines.push(`  ${cond ? 'PASS' : 'FAIL'}  ${msg}`)
    return cond
  }

  // A documented finding that should NOT fail the build (coverage gap, expected evasion).
  note(flagged: boolean, msg: string): void {
    if (flagged) this.soft++
    this.lines.push(`  ${flagged ? 'GAP ' : 'ok  '}  ${msg}`)
  }

  info(msg: string): void { this.lines.push(`        ${msg}`) }
}

// Fragment-assembled, clearly-fake secret samples. Assembled at call time so this
// source never holds a contiguous credential shape (mirrors lib/patterns SAFETY NOTE).
const rnd = (n: number) => {
  const a = 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnpqrstuvwxyz0123456789'
  let s = ''
  for (let i = 0; i < n; i++) s += a[Math.floor(Math.random() * a.length)]
  return s
}
export { rnd }
