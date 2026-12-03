package main

// #308 — losing vault.key must never silently mint a new one.
//
// Go twin of daemon/test/key-loss.ts. This binary is the PreToolUse gate on the CLI install,
// so it is the path that actually runs on a customer's machine: if it mints a replacement key,
// every ZNXR_ token already written into their files points at ciphertext sealed under a key
// that no longer exists, and the plaintext is unrecoverable.
//
// Reproduced on a clean container install of the shipped 0.2.4 artifact before this fix: the
// same credential tokenized to a different value after `rm vault.key`, the original entry was
// still listed in vault.db looking healthy, and `zenux verify` reported PASS 18/18.

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

// each case gets its own ZENUX_DIR and a cleared key cache, because a cached key is not what a
// fresh hook process sees — and a hook process is what runs per tool call.
func withVaultDir(t *testing.T, fn func(dir string)) {
	t.Helper()
	dir := t.TempDir()
	t.Setenv("ZENUX_DIR", dir)
	cachedKey = nil
	defer func() { cachedKey = nil }()
	fn(dir)
}

func TestFreshInstallStillCreatesAKey(t *testing.T) {
	// Guard rail first: if the fix broke the fresh-install path it broke every first run.
	withVaultDir(t, func(dir string) {
		tok := issue("ghp_"+"0123456789abcdef0123456789abcdef0123", "GitHub Token", nil, evidence{})
		if tok == "" {
			t.Fatal("fresh install: issue() refused on a vault that has no key and no entries")
		}
		if _, err := os.Stat(filepath.Join(dir, "vault.key")); err != nil {
			t.Fatalf("fresh install: vault.key was not created: %v", err)
		}
	})
}

func TestMissingKeyOverPopulatedVaultIsRefused(t *testing.T) {
	withVaultDir(t, func(dir string) {
		secret := "ghp_" + "fedcba9876543210fedcba9876543210fedc"
		first := issue(secret, "GitHub Token", nil, evidence{})
		if first == "" {
			t.Fatal("setup: the first issue() should have succeeded")
		}
		keyPath := filepath.Join(dir, "vault.key")
		before, err := os.ReadFile(keyPath)
		if err != nil {
			t.Fatalf("setup: reading the key: %v", err)
		}

		// The user's file now holds `first`. The key disappears — a restore that skipped
		// dotfiles, a sync tool, a cleanup script, or an attacker at the agent's UID, for whom
		// this is a one-command destruction primitive.
		if err := os.Remove(keyPath); err != nil {
			t.Fatalf("setup: removing the key: %v", err)
		}
		cachedKey = nil // a new hook process starts cold

		second := issue(secret, "GitHub Token", nil, evidence{})
		if second != "" {
			t.Errorf("issue() succeeded with a missing key over a populated vault (returned %q); "+
				"callers treat a non-empty return as 'tokenize', so this silently starts a second vault", second)
		}
		if _, err := os.Stat(keyPath); err == nil {
			after, _ := os.ReadFile(keyPath)
			if string(after) != string(before) {
				t.Error("a NEW key was minted — every existing ZNXR_ token is now permanently unresolvable")
			} else {
				t.Error("a key file was recreated where none should have been written")
			}
		}

		// The original entry must survive so restoring the key restores access. Refusing has to
		// be recoverable, or it is just a slower kind of data loss.
		raw, err := os.ReadFile(filepath.Join(dir, "vault.db"))
		if err != nil {
			t.Fatalf("vault.db should still exist: %v", err)
		}
		var db map[string]json.RawMessage
		if err := json.Unmarshal(raw, &db); err != nil {
			t.Fatalf("vault.db should still be valid JSON: %v", err)
		}
		if _, ok := db[first]; !ok {
			t.Error("the original entry was dropped — nothing left to recover once the key is restored")
		}
	})
}

func TestRestoringTheKeyRestoresAccess(t *testing.T) {
	withVaultDir(t, func(dir string) {
		secret := "ghp_" + "aaaabbbbccccddddeeeeffff0000111122223"
		tok := issue(secret, "GitHub Token", nil, evidence{})
		keyPath := filepath.Join(dir, "vault.key")
		saved, err := os.ReadFile(keyPath)
		if err != nil {
			t.Fatalf("setup: %v", err)
		}
		if err := os.Remove(keyPath); err != nil {
			t.Fatalf("setup: %v", err)
		}
		cachedKey = nil
		if got := issue(secret, "GitHub Token", nil, evidence{}); got != "" {
			t.Fatalf("expected a refusal while the key was missing, got %q", got)
		}
		if err := os.WriteFile(keyPath, saved, 0o600); err != nil {
			t.Fatalf("restore: %v", err)
		}
		cachedKey = nil
		if got := issue(secret, "GitHub Token", nil, evidence{}); got != tok {
			t.Errorf("after restoring the key the credential should tokenize to its original value; got %q want %q", got, tok)
		}
	})
}

func TestEmptyVaultDbIsStillAFreshInstall(t *testing.T) {
	// `{}` is a legitimately empty vault, not damage and not loss — a fresh install that has
	// written the file but holds nothing. It must not be mistaken for the #308 condition.
	withVaultDir(t, func(dir string) {
		if err := os.WriteFile(filepath.Join(dir, "vault.db"), []byte("{}"), 0o600); err != nil {
			t.Fatalf("setup: %v", err)
		}
		if tok := issue("ghp_"+"1111222233334444555566667777888899990", "GitHub Token", nil, evidence{}); tok == "" {
			t.Error("an empty vault.db must still allow a key to be created")
		}
	})
}
