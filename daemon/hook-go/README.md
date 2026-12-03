# znxr-hook-go — the PreToolUse hook, in Go

A **zero-dependency, single static binary** reimplementation of `daemon/znxr-hook.ts`.
Why: the hook runs on *every* tool call and must be present on every client machine.
A Go binary removes the Node runtime requirement, starts in ~1–2 ms instead of ~50–100 ms,
and shrinks the supply-chain surface to stdlib-only — matching how the rest of the space
ships (gitleaks/trufflehog/doppler/vault are all Go single binaries).

## Byte-compatible with the Node vault (verified)
The daemon and egress proxy stay in Node and read the same `~/.zenux/vault.{key,db}` and
`audit.jsonl`, so this binary is a **drop-in**: same hex 32-byte key, same
`ivHex:tagHex:cipherHex` AES-256-GCM format, same deterministic `HMAC-SHA256` token, same
JSON schemas.

Validated live:
- Go and Node produce the **identical token** for the same secret + key.
- The Node vault **decrypts a Go-written entry** back to the plaintext.
- **14/14 detection parity** across all secret types (Anthropic/OpenAI/Stripe/AWS/GitHub/
  JWT/connection-string/private-key/base64-encoded) plus benign inputs (0 false positives).

## Build
```
CGO_ENABLED=0 go build -trimpath -ldflags "-s -w" -o znxr-hook-go .
# cross-compile: GOOS=darwin GOARCH=arm64 / GOOS=linux GOARCH=amd64 / GOOS=windows ...
go test ./...
```

## Status
Proven and ready, **not yet wired into the shipped bundle**. Cutover (build per-platform
binaries, ship them in the tarball, point `settings.local.json` at the binary instead of
`node znxr-hook.js`) is a deliberate next step.

## Known intentional divergences
- Encoded-run cap is `{24,1000}` (Go RE2's max repeat) vs the Node `{24,8192}` — still far
  larger than any real encoded secret, and safer against pathological input.
- If the local CA doesn't exist yet, the auto-egress prefix is skipped (the Node daemon
  generates the CA); the Node hook would shell out to openssl. Same fail-safe outcome.
