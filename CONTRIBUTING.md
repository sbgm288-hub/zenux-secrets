# Contributing to Zenux

Zenux is a security tool for secrets. The number-one rule of this repo follows from that:

## Never commit a real secret — not even in a test

This repo is scanned on every PR (`.github/workflows/ci.yml` runs gitleaks over the **full git
history**). A real credential in a commit fails CI, and — because history is forever — is treated
as a leak even after you delete it. If you ever do commit one: **rotate/revoke it first**, then
rewrite history.

### How to write test fixtures safely

Zenux's own PreToolUse gate tokenizes credential shapes in files as they're written, and gitleaks
flags them. Two techniques keep fixtures both realistic and safe:

- **Fragment assembly.** Build a credential shape from pieces so no contiguous secret exists in the
  source, e.g. ``const key = ['sk','-ant-','api03-', rnd(30)].join('')``. See
  `daemon/lib/patterns.ts` (the `j(...)` helper) and `daemon/test/`.
- **Obvious placeholders.** Use values that are clearly not real: `sk-ant-api03-REAL`, or a
  Zenux `ZNXR_<24 hex>` token. These are allowlisted in `.gitleaks.toml` **by exact value** —
  never allowlist a whole path, so a real secret slipped into a test file is still caught.

## Before you push

```bash
gitleaks detect --source . -c .gitleaks.toml   # must report "no leaks found"
cd daemon && npx tsc --noEmit                  # must be clean
cd daemon/hook-go && go build ./... && go test ./...
```

## Ground rules

- **A GitHub issue before any change**, however small.
- **TypeScript compiles clean** (`npx tsc --noEmit`) before committing.
- **No fake data in the product** — empty state over fake state.
- Keep the Node (`daemon/lib/patterns.ts`) and Go (`daemon/hook-go/detect.go`) detectors at
  **parity** — a change to one needs the mirror change in the other.
