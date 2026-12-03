package main

// #209 (Go parity with daemon/test/vault-unreadable.ts): an unreadable vault must never be
// mistaken for an empty one, and must never be overwritten. Both runtimes used to swallow
// every read failure into an empty map — the Go comment even said "corrupt -> empty, same
// as vault.ts" — so the next tokenization wrote a one-entry vault over the damaged file
// and killed every ZNXR_ token already sitting in the user's files.
//
// The asymmetry: refusing to seal a new secret is recoverable, overwriting the vault is not.

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestVaultUnreadableIsNotEmpty(t *testing.T) {
	dir := t.TempDir()
	os.Setenv("ZENUX_DIR", dir)
	cachedKey = nil
	db := filepath.Join(dir, "vault.db")

	// A MISSING vault is still legitimately empty — a fresh install, not damage.
	if m, err := loadDB(); err != nil || len(m) != 0 {
		t.Fatalf("missing vault.db should read as empty with no error, got %v / %v", m, err)
	}

	secret := strings.Join([]string{"sk", "-ant-", "api03-", strings.Repeat("a", 40)}, "")
	host := "api.anthropic.com"
	tok := issue(secret, "Anthropic API Key", &host, evidence{preview: "x", secretLength: len(secret)})
	if tok == "" {
		t.Fatal("issue() failed on a healthy vault")
	}
	good, err := os.ReadFile(db)
	if err != nil {
		t.Fatalf("could not read the healthy vault: %v", err)
	}

	for _, tc := range []struct{ name, content string }{
		{"corrupt_json", "{ this is not json"},
		{"zero_bytes", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := os.WriteFile(db, []byte(tc.content), 0o600); err != nil {
				t.Fatal(err)
			}
			if _, err := loadDB(); err == nil {
				t.Fatal("loadDB returned no error on a damaged vault — it reads as empty")
			}
			// The destruction path: a write after a failed load must not reinitialise.
			if got := issue(secret, "Anthropic API Key", &host, evidence{preview: "x", secretLength: len(secret)}); got != "" {
				t.Fatalf("issue() proceeded against a damaged vault and returned %q", got)
			}
			after, err := os.ReadFile(db)
			if err != nil {
				t.Fatal(err)
			}
			if string(after) != tc.content {
				t.Fatalf("the damaged vault was overwritten: %q -> %q", tc.content, string(after))
			}
			// And it was preserved for recovery.
			ents, _ := os.ReadDir(dir)
			found := false
			for _, e := range ents {
				if strings.HasPrefix(e.Name(), "vault.db.corrupt.") {
					found = true
				}
			}
			if !found {
				t.Fatal("the damaged vault was not copied aside for recovery")
			}
			if err := os.WriteFile(db, good, 0o600); err != nil {
				t.Fatal(err)
			}
			for _, e := range ents {
				if strings.HasPrefix(e.Name(), "vault.db.corrupt.") {
					os.Remove(filepath.Join(dir, e.Name()))
				}
			}
		})
	}

	// A healthy vault still works after all of that, and the token stays stable.
	if got := issue(secret, "Anthropic API Key", &host, evidence{preview: "x", secretLength: len(secret)}); got != tok {
		t.Fatalf("healthy vault stopped issuing the stable token: %q vs %q", got, tok)
	}
}
