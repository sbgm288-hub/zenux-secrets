#!/usr/bin/env bash
# Build apps/installer/zenux-daemon.tgz — the public bundle that zenux-cli.sh
# downloads. esbuild bundles the daemon + hooks + connector into self-contained
# .js (deps like `ws` inlined), so the user side needs only Node — no ts-node,
# no npm install. Run `npm ci` in daemon/ and apps/dashboard/ first; this script
# executes all behavioral/build gates and then produces the release artifact.
set -euo pipefail
root="$(cd "$(dirname "$0")/../.." && pwd)"
daemon="$root/daemon"
dashboard="$root/apps/dashboard"
dist="$dashboard/dashboard-dist"
out="$root/apps/installer/zenux-daemon.tgz"
ts_node="$daemon/node_modules/.bin/ts-node"
esbuild="$daemon/node_modules/.bin/esbuild"
minimum_go="1.26.6"

# esbuild writes source-path comments into every bundle relative to the caller's current
# directory. Without a canonical cwd, invoking this script from apps/installer versus the
# repository root produced different bytes even with identical source and SOURCE_DATE_EPOCH.
cd "$root"

# A release build must be derived only from the checked-in lockfiles. In particular,
# never let npx download a mutable package at build time.
[ -x "$ts_node" ] || { echo "[gate] ABORT: run 'npm ci' in daemon/ first"; exit 1; }
[ -x "$esbuild" ] || { echo "[gate] ABORT: run 'npm ci' in daemon/ first"; exit 1; }
[ -d "$dashboard/node_modules" ] || { echo "[gate] ABORT: run 'npm ci' in apps/dashboard/ first"; exit 1; }

# Pre-deploy gate: the secret-detection scorecard must pass before we ship a tarball.
# Any HARD failure (a covered detector regressed, a fail-safe broke, crypto integrity
# failed) aborts the build. Soft findings (known coverage gaps) do not block.
echo "[gate] running secret-detection test suite..."
( cd "$daemon" && ZENUX_REBUILDING_TARBALL=1 "$ts_node" --transpile-only test/run.ts ) \
  || { echo "[gate] ABORT: test suite failed — not building tarball"; exit 1; }

echo "[gate] building dashboard from the locked source tree..."
( cd "$dashboard" && npm test ) \
  || { echo "[gate] ABORT: dashboard cloud-boundary tests failed — not building tarball"; exit 1; }
( cd "$dashboard" && npm run build ) \
  || { echo "[gate] ABORT: dashboard build failed — not building tarball"; exit 1; }
[ -d "$dist" ] || { echo "[gate] ABORT: dashboard build produced no dashboard-dist/"; exit 1; }

# Native hooks are part of the supported release, not an optional local optimisation.
# Refuse stale toolchains because the Go standard library is statically linked into all
# four binaries and cannot be patched after publication.
go_bin="${GO_BIN:-$(command -v go || true)}"
[ -n "$go_bin" ] && [ -x "$go_bin" ] \
  || { echo "[go] ABORT: Go >= $minimum_go is required for a release build"; exit 1; }
go_version="$($go_bin env GOVERSION)"
node - "$go_version" "$minimum_go" <<'NODE' \
  || { echo "[go] ABORT: $go_version is older than required go$minimum_go"; exit 1; }
const [actualText, minimumText] = process.argv.slice(2);
const parse = (value) => {
  const match = value.match(/^(?:go)?(\d+)\.(\d+)(?:\.(\d+))?/);
  if (!match) throw new Error(`unrecognised Go version: ${value}`);
  return match.slice(1).map((part) => Number(part || 0));
};
const actual = parse(actualText);
const minimum = parse(minimumText);
const cmp = actual.findIndex((value, index) => value !== minimum[index]);
process.exit(cmp === -1 || actual[cmp] > minimum[cmp] ? 0 : 1);
NODE
echo "[go] using $go_version ($go_bin)"

stage="$(mktemp -d)"
out_tmp="$out.tmp.$$"
trap 'rm -rf "$stage"; rm -f "$out_tmp"' EXIT

# Bundle each entrypoint to a single self-contained CJS file. ws's optional
# native accelerators are excluded; ws falls back to its pure-JS path at runtime.
"$esbuild" \
  "$daemon/znxr-hook.ts" \
  "$daemon/znxr-post-hook.ts" \
  "$daemon/znxr-prompt-hook.ts" \
  "$daemon/znxr-daemon.ts" \
  "$daemon/znxr-connect.ts" \
  "$daemon/znxr-launch.ts" \
  "$daemon/znxr-uninstall.ts" \
  "$daemon/znxr-restore.ts" \
  "$daemon/znxr-rotate.ts" \
  "$daemon/znxr-verify.ts" \
  "$daemon/znxr-status.ts" \
  "$daemon/znxr-wincli.ts" \
  --bundle --platform=node --target=node18 --format=cjs \
  --external:bufferutil --external:utf-8-validate \
  --outdir="$stage"

# #168: esbuild bundles each entrypoint standalone with no package.json shipped alongside,
# so daemon/lib/version.ts (read by /api/status and `zenux verify`) can't fall back to
# package.json's version field in a production install. Write the real version into the
# bundle so an installed machine can be identified against source.
node -p "require('$daemon/package.json').version" > "$stage/VERSION"

# #411: the SAME field also drives the publicly served /VERSION (which `zenux version --check`
# fetches) and the version the marketing site prints. Those two are copies a human maintains,
# and a copy that disagrees with the artifact beside it makes `--check` tell every up-to-date
# customer they are out of date — or the reverse. Regenerate them here so a release build
# physically cannot publish a /VERSION that describes a different bundle than the one it just
# wrote. `--check` in the test suite catches the same drift before a build ever runs.
node "$root/scripts/sync-version.mjs"

# Native Go PreToolUse hook — one static binary per supported platform.
echo "[go] cross-compiling native hook (linux/darwin × amd64/arm64)..."
for t in linux/amd64 linux/arm64 darwin/amd64 darwin/arm64; do
  goos="${t%/*}"; goarch="${t#*/}"
  ( cd "$daemon/hook-go" && CGO_ENABLED=0 GOOS="$goos" GOARCH="$goarch" \
      "$go_bin" build -trimpath -buildvcs=false -ldflags "-s -w -buildid=" \
      -o "$stage/znxr-hook-$goos-$goarch" . ) \
    || { echo "[go] ABORT: cross-compile failed for $t"; exit 1; }
  embedded_version="$($go_bin version -m "$stage/znxr-hook-$goos-$goarch" | awk 'NR == 1 { print $2 }')"
  [ "$embedded_version" = "$go_version" ] \
    || { echo "[go] ABORT: $t binary reports $embedded_version, expected $go_version"; exit 1; }
done

# the `zenux` CLI dispatcher (put on PATH by the connector)
cp "$root/apps/installer/zenux" "$stage/zenux" && chmod +x "$stage/zenux"
# Windows equivalent (#263): zenux.cmd forwards to znxr-wincli.js; install.ps1 puts it on the
# user PATH with zenux-path.ps1, which the uninstallers also use to take it off again.
install -m 0644 "$root/apps/installer/zenux.cmd" "$stage/zenux.cmd"
install -m 0644 "$root/apps/installer/zenux-path.ps1" "$stage/zenux-path.ps1"

# ship the MIT license text inside the bundle
install -m 0644 "$root/LICENSE" "$stage/LICENSE"

# ship the third-party license texts too (minified bundles drop their comments); refuse a
# stale file so the notices always describe the exact dependencies in this build
GO_BIN="$go_bin" node "$root/scripts/third-party-notices.mjs" --check \
  || { echo "[notices] ABORT: THIRD-PARTY-NOTICES is stale"; exit 1; }
install -m 0644 "$root/THIRD-PARTY-NOTICES" "$stage/THIRD-PARTY-NOTICES"

cp -R "$dist" "$stage/dashboard-dist"

# Ship an internal manifest so an extracted installation can be audited independently of
# the outer transport checksum. The manifest intentionally does not hash itself.
( cd "$stage" && find . -type f ! -name SHA256SUMS -print0 | LC_ALL=C sort -z | xargs -0 sha256sum ) \
  > "$stage/SHA256SUMS"

# GNU tar + gzip -n make repeated builds of the same commit byte-for-byte identical.
#
# --mode is not optional decoration: without it the archive inherits the BUILDER'S UMASK.
# Every other axis was already normalised here — owner, group, mtime, atime/ctime, gzip's
# own header — which made this the last one standing, and it hid for exactly that reason:
# each machine reproduced itself perfectly, so "two byte-identical builds" passed on any
# single host while cross-machine verification was impossible.
#
# Measured 2026-08-15 (#297). Identical source, identical pins (node 22, go1.26.6), and all
# 19 payload files byte-identical between GitHub Actions and a workstation — yet:
#     umask 002 (workstation default)  ->  6b0aa07f…   files 0664, dirs 0775
#     umask 022 (CI runner default)    ->  867f5099…   files 0644, dirs 0755
# Setting `umask 022` locally reproduced CI's hash exactly, which is what identified this.
#
# The mode must be set ABSOLUTELY, not relatively. `go-w` was tried first and is not enough:
# it only ever removes bits, so umask 002 and 022 converged but umask 077 still produced a
# third hash (files already 0600, nothing to strip). `u=rwX,go=rX` pins every member to
# 0755 or 0644 from any starting umask — capital X sets the execute bit only where it is
# already set or on a directory, so `zenux` stays executable and no data file gains +x.
# Verified across umask 002 / 022 / 077: one hash.
source_date_epoch="${SOURCE_DATE_EPOCH:-0}"
tar --sort=name --mtime="@$source_date_epoch" --clamp-mtime \
  --owner=0 --group=0 --numeric-owner --mode='u=rwX,go=rX' \
  --pax-option=delete=atime,delete=ctime \
  -cf - -C "$stage" . | gzip -n > "$out_tmp"
mv "$out_tmp" "$out"
echo "built $out ($(wc -c <"$out") bytes)"
echo "contents:"
tar -tzf "$out" | sed 's/^/  /'

# Integrity check for the install scripts (#98): publish a detached SHA-256 so
# install.sh/zenux-cli.sh can verify the tarball before extracting it. This defends
# against post-deploy tampering / CDN cache poisoning, not a compromised origin (the
# hash is served from the same host) — documented honestly in SECURITY.md.
if command -v sha256sum >/dev/null 2>&1; then
  (cd "$(dirname "$out")" && sha256sum "$(basename "$out")" > "$(basename "$out").sha256")
elif command -v shasum >/dev/null 2>&1; then
  (cd "$(dirname "$out")" && shasum -a 256 "$(basename "$out")" > "$(basename "$out").sha256")
else
  echo "[gate] ABORT: neither sha256sum nor shasum found — cannot publish tarball checksum"; exit 1
fi
echo "checksum: $(cat "$out.sha256")"
