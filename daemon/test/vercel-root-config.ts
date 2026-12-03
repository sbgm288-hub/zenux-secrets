// The installer site is deployed from the repo root, so a root vercel.json points Vercel at
// apps/installer (outputDirectory) — the same thing the dashboard's Root Directory field does.
// Vercel reads only ONE vercel.json per deploy: the root one when Root Directory is empty,
// apps/installer/vercel.json when it is set. Both must therefore carry the same security
// headers, rewrites and redirects, or the live site silently loses its CSP/HSTS depending on a
// dashboard setting. This test fails the moment the two drift apart.

import * as fs from 'fs'
import * as path from 'path'
import { Checker } from './_util'

export function run(): Checker {
  const c = new Checker()
  const ROOT = path.join(__dirname, '..', '..')
  const root = JSON.parse(fs.readFileSync(path.join(ROOT, 'vercel.json'), 'utf8'))
  const inst = JSON.parse(fs.readFileSync(path.join(ROOT, 'apps', 'installer', 'vercel.json'), 'utf8'))
  c.ok(root.outputDirectory === 'apps/installer', 'root vercel.json serves apps/installer')
  for (const k of ['headers', 'rewrites', 'redirects']) {
    c.ok(JSON.stringify(root[k]) === JSON.stringify(inst[k]), `root and installer vercel.json agree on ${k}`)
  }
  const csp = (inst.headers?.[0]?.headers ?? []).some((h: any) => h.key === 'Content-Security-Policy')
  c.ok(csp, 'the site keeps its Content-Security-Policy header')
  return c
}
