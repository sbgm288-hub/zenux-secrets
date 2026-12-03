#!/usr/bin/env bash
# Regenerate the plugin's vendored hook bundles from daemon/ source.
#
# The plugin ships standalone CJS bundles because Claude Code runs `node
# ${CLAUDE_PLUGIN_ROOT}/hooks/bin/znxr-hook.js` directly — there is no npm install, no
# ts-node, and no node_modules at the user's end. That makes hooks/bin/*.js a COPY of the
# daemon, and copies rot: the bundles first vendored for #151 predated #203, so the plugin
# would have shipped the ~2.1s-per-tool-call stall that #204 had already removed from source.
#
# So: never hand-edit hooks/bin/*.js. Run this, commit the result. Freshness is enforced by
# daemon/test/plugin-bundle-freshness.ts, which recomputes SOURCES.sha256 from the repo and
# fails if source moved without a rebuild.
#
# esbuild is pinned in daemon/package.json and invoked from node_modules/.bin — `npx --yes
# esbuild` resolves whatever is latest/cached, the same trap CLAUDE.md documents for npx tsc
# and npx ts-node.
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
root="$(cd "$here/.." && pwd)"
daemon="$root/daemon"
esbuild="$daemon/node_modules/.bin/esbuild"

[ -x "$esbuild" ] || { echo "esbuild not found at $esbuild — run: (cd daemon && npm install)"; exit 1; }

mkdir -p "$here/bin"
meta="$(mktemp)"
trap 'rm -f "$meta"' EXIT

"$esbuild" \
  "$daemon/znxr-hook.ts" \
  "$daemon/znxr-post-hook.ts" \
  "$daemon/znxr-prompt-hook.ts" \
  --bundle --platform=node --target=node18 --format=cjs \
  --external:bufferutil --external:utf-8-validate \
  --metafile="$meta" \
  --outdir="$here/bin" >/dev/null

# Record the exact source files esbuild pulled in, with their hashes. The test recomputes
# this from the repo, so drift in ANY transitive dependency (lib/patterns.ts, lib/vault.ts,
# lib/hook-matchers.ts, …) is caught — not just the two entrypoints. Hashing sources rather
# than byte-comparing the bundle keeps the check independent of esbuild's own version, whose
# output formatting is not stable across releases.
node -e '
  const fs = require("fs"), path = require("path"), crypto = require("crypto");
  const meta = JSON.parse(fs.readFileSync(process.argv[1], "utf8"));
  const root = process.argv[2];
  const inputs = new Set();
  for (const out of Object.values(meta.outputs)) for (const k of Object.keys(out.inputs)) inputs.add(k);
  const lines = [...inputs].sort().map(rel => {
    const h = crypto.createHash("sha256").update(fs.readFileSync(path.join(root, rel))).digest("hex");
    return h + "  " + rel;
  });
  fs.writeFileSync(path.join(root, "hooks", "bin", "SOURCES.sha256"), lines.join("\n") + "\n");
  console.log("hooks/bin: rebuilt from " + lines.length + " source files");
' "$meta" "$root"
