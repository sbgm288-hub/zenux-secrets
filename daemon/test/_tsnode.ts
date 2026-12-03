// Cross-platform ts-node spawning for the test suite (#180).
//
// The suite used to spawn `node_modules/.bin/ts-node` directly. On Windows that path
// is a shell shim with no extension, so spawnSync cannot execute it: the child never
// starts, status is null, stdout is empty - and every assertion that reads the hook's
// output fails with no hint as to why. It reads as "the hook stopped tokenizing", which
// is the worst possible false alarm for a secrets tool. 18 assertions failed that way.
//
// Resolving ts-node's JS entry point and running it with the CURRENT node binary works
// identically on Windows, macOS and Linux. Same technique the MCP server uses for its
// own Windows spawn problem.
import { spawnSync, SpawnSyncOptions, SpawnSyncReturns } from 'child_process'
import * as path from 'path'

const DAEMON_DIR = path.resolve(__dirname, '..')

// Resolved once. Throws loudly at import if ts-node is missing - better than every
// spawn failing mysteriously later.
export const TS_BIN: string = require.resolve('ts-node/dist/bin.js', { paths: [DAEMON_DIR] })

export function tsArgs(script: string, extra: string[] = []): string[] {
  return [TS_BIN, '--transpile-only', ...extra, script]
}

// Drop-in for spawnSync(TSNODE, ['--transpile-only', script], opts).
//
// maxBuffer defaults to 64MB: spawnSync KILLS a child whose stdout exceeds the limit
// (1MB by default), which is indistinguishable from a hang or a crash. Hook payloads
// carrying a large file body blow past 1MB easily.
// Returns the string-encoded shape: encoding defaults to utf8 here and every caller in
// the suite reads r.stdout as a string, so the return type says so rather than making
// each call site narrow `string | Buffer`.
export function spawnTs(script: string, opts: SpawnSyncOptions = {}): SpawnSyncReturns<string> {
  return spawnSync(process.execPath, tsArgs(script), {
    encoding: 'utf8',
    maxBuffer: 64 * 1024 * 1024,
    ...opts,
  }) as unknown as SpawnSyncReturns<string>
}
