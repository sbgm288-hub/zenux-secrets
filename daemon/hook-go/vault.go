package main

// Vault — byte-compatible with daemon/lib/vault.ts so a token this Go hook writes
// resolves in the Node proxy: same hex 32-byte key file, same ivHex:tagHex:cipherHex
// AES-256-GCM format, same deterministic HMAC-SHA256 token, same vault.db JSON schema.

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

func zenuxDir() string {
	if d := os.Getenv("ZENUX_DIR"); d != "" {
		return d
	}
	h, _ := os.UserHomeDir()
	return filepath.Join(h, ".zenux")
}

func keyFile() string { return filepath.Join(zenuxDir(), "vault.key") }
func dbFile() string  { return filepath.Join(zenuxDir(), "vault.db") }

// MkdirAll's mode only applies on creation — it's a no-op if the dir already exists, so an
// older install left group-writable (0775) stays that way forever. The explicit Chmod forces
// it back to 0700 on every call, closing the same-group create/rename/unlink surface (#123).
func ensureZenuxDir() error {
	if err := os.MkdirAll(zenuxDir(), 0o700); err != nil {
		return err
	}
	return os.Chmod(zenuxDir(), 0o700)
}

func lockFile() string { return filepath.Join(zenuxDir(), "vault.db.lock") }

const (
	lockStaleAfter = 5 * time.Second // a lock file older than this is assumed abandoned by a dead process
	lockTimeout    = 5 * time.Second // give up waiting and proceed unlocked rather than hang the hook forever
	lockRetry      = 20 * time.Millisecond
)

// Advisory cross-process lock via O_EXCL create — deliberately the SAME scheme and the SAME
// lock file as vault.ts's acquireLock(), so the Go hook and the Node daemon/proxy/post-hook
// serialize against EACH OTHER (#116). A lock that only worked within one runtime would miss
// the case that actually happens: the Go PreToolUse hook and the Node post-hook both writing
// vault.db during the same tool call.
//
// Best-effort: a timed-out wait proceeds UNLOCKED rather than hanging. The caller is a hook in
// the user's critical path, and blocking it forever is a worse failure than a rare lost update.
func acquireLock() (release func()) {
	if err := ensureZenuxDir(); err != nil {
		return func() {}
	}
	start := time.Now()
	for {
		f, err := os.OpenFile(lockFile(), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
		if err == nil {
			f.Close()
			return func() { _ = os.Remove(lockFile()) }
		}
		if !errors.Is(err, os.ErrExist) {
			return func() {}
		}
		if st, statErr := os.Stat(lockFile()); statErr == nil {
			if time.Since(st.ModTime()) > lockStaleAfter {
				_ = os.Remove(lockFile())
				continue
			}
		} else {
			continue // lock vanished between OpenFile and Stat — retry immediately
		}
		if time.Since(start) > lockTimeout {
			return func() {}
		}
		time.Sleep(lockRetry)
	}
}

func withLock(fn func()) {
	release := acquireLock()
	defer release()
	fn()
}

var cachedKey []byte

// Load-or-create the 32-byte vault key, stored hex-encoded (matches vault.ts loadKey).
// O_EXCL closes the create-time TOCTOU (#116): two processes racing the "no key file yet"
// check can no longer both generate and write a DIFFERENT key, which would silently orphan
// every token already issued under whichever key lost the race. Create is attempted FIRST and
// an EEXIST is treated as "someone else got there" — that ordering is the whole point; a
// read-then-create keeps the window open.
// #308: a MISSING key over a POPULATED vault is credential loss, not a fresh install.
// Minting a replacement is silent and irreversible — every ZNXR_ token already written into the
// user's files was sealed under the old key and could never be opened again, while `zenux
// verify` kept printing PASS because its own fresh canary round-trips under the new key.
// Refusing is recoverable; minting is not. TS twin: lib/vault.ts VaultKeyMissingError.
//
// Advisory only — it does NOT reopen #116's create-time race. The O_EXCL create below still
// decides the winner between two racing processes, and on a genuinely fresh install (no
// vault.db) dbHasEntries() is false, so that path is untouched.
func dbHasEntries() bool {
	raw, err := os.ReadFile(dbFile())
	if err != nil {
		return false
	}
	var m map[string]json.RawMessage
	if json.Unmarshal(raw, &m) != nil {
		// Unparseable is damage, not emptiness — loadDB() owns that call (#209).
		return false
	}
	return len(m) > 0
}

var errVaultKeyMissing = errors.New(
	"vault.key is missing but vault.db still holds entries — refusing to mint a replacement, " +
		"which would leave every existing ZNXR_ token permanently unresolvable (#308)")

func vaultKey() ([]byte, error) {
	if cachedKey != nil {
		return cachedKey, nil
	}
	if err := ensureZenuxDir(); err != nil {
		return nil, err
	}
	if _, statErr := os.Stat(keyFile()); errors.Is(statErr, os.ErrNotExist) && dbHasEntries() {
		return nil, errVaultKeyMissing
	}
	k := make([]byte, 32)
	if _, e := rand.Read(k); e != nil {
		return nil, e
	}
	f, err := os.OpenFile(keyFile(), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err == nil {
		if _, e := f.WriteString(hex.EncodeToString(k)); e != nil {
			f.Close()
			return nil, e
		}
		if e := f.Sync(); e != nil {
			f.Close()
			return nil, e
		}
		f.Close()
		cachedKey = k
		return k, nil
	}
	if !errors.Is(err, os.ErrExist) {
		return nil, err
	}
	raw, err := os.ReadFile(keyFile())
	if err != nil {
		return nil, err
	}
	kk, e := hex.DecodeString(strings.TrimSpace(string(raw)))
	if e != nil {
		return nil, e
	}
	cachedKey = kk
	return kk, nil
}

// Additional Authenticated Data for an entry (#115). MUST stay byte-identical to aadFor()
// in ../lib/vault.ts, or a token sealed by this hook will not decrypt in the Node proxy and
// the user's credential becomes unresolvable.
//
// Length-prefixed rather than JSON precisely so the two languages cannot drift: len() here
// and Buffer.byteLength(_, 'utf8') there are both UTF-8 byte counts. A nil allowedHost maps
// to a single space (0x20), matching the TS `allowedHost ?? ' '`.
//
// That last sentence was true of this file and FALSE of vault.ts for the life of this branch:
// vault.ts held a raw NUL there, which renders as a space in every editor and makes git treat
// the file as binary, so the drift was invisible in review (#215). Both are one byte, so the
// length prefix does not disambiguate them either. Verify a change here by RUNNING the
// cross-runtime case in test/vault-aad.ts with a fixture that has no inferable host — a
// fixture that does get one never reaches this sentinel.
func aadFor(token, typ string, allowedHost *string) []byte {
	h := " "
	if allowedHost != nil {
		h = *allowedHost
	}
	var b strings.Builder
	for _, p := range []string{"ZNXRv1", token, typ, h} {
		b.WriteString(strconv.Itoa(len(p)))
		b.WriteString(":")
		b.WriteString(p)
	}
	return []byte(b.String())
}

// ivHex:tagHex:cipherHex — Go's GCM Seal appends the tag, so split it off to match the
// Node format (which stores tag separately via getAuthTag()).
func encryptSecret(plain string, aad []byte) (string, error) {
	k, err := vaultKey()
	if err != nil {
		return "", err
	}
	block, err := aes.NewCipher(k)
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block) // 12-byte nonce, 16-byte tag — same as Node
	if err != nil {
		return "", err
	}
	iv := make([]byte, 12)
	if _, err := rand.Read(iv); err != nil {
		return "", err
	}
	sealed := gcm.Seal(nil, iv, []byte(plain), aad)
	ct, tag := sealed[:len(sealed)-16], sealed[len(sealed)-16:]
	return hex.EncodeToString(iv) + ":" + hex.EncodeToString(tag) + ":" + hex.EncodeToString(ct), nil
}

// Inverse of encryptSecret. The hook never needs a plaintext to DO anything with — resolution
// is the proxy's job — but it needs one to VERIFY an entry before re-sealing it under a new
// AAD during the #195 host upgrade. Without that check, issue() would launder a tampered
// entry: an attacker edits allowedHost in vault.db (breaking the tag), triggers a re-sighting,
// and the upgrade rewrites their edit into a valid entry. Pass aad = nil for a legacy
// (pre-#115) entry, which was sealed without one.
func decryptSecret(enc string, aad []byte) (string, error) {
	parts := strings.Split(enc, ":")
	if len(parts) != 3 {
		return "", fmt.Errorf("malformed enc")
	}
	iv, err := hex.DecodeString(parts[0])
	if err != nil {
		return "", err
	}
	tag, err := hex.DecodeString(parts[1])
	if err != nil {
		return "", err
	}
	ct, err := hex.DecodeString(parts[2])
	if err != nil {
		return "", err
	}
	k, err := vaultKey()
	if err != nil {
		return "", err
	}
	block, err := aes.NewCipher(k)
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	// Node stores the tag separately; Go's Open wants it appended to the ciphertext.
	plain, err := gcm.Open(nil, iv, append(append([]byte{}, ct...), tag...), aad)
	if err != nil {
		return "", err
	}
	return string(plain), nil
}

// Deterministic, non-reversible token — identical bytes to vault.ts tokenFor().
func tokenFor(secret string) string {
	k, _ := vaultKey()
	mac := hmac.New(sha256.New, k)
	mac.Write([]byte(secret))
	return "ZNXR_" + hex.EncodeToString(mac.Sum(nil))[:24]
}

type entry struct {
	Token        string  `json:"token"`
	Type         string  `json:"type"`
	Enc          string  `json:"enc"`
	AllowedHost  *string `json:"allowedHost"`
	AAD          int     `json:"aad,omitempty"` // 1 => sealed with aadFor() bound in (#115)
	Created      string  `json:"created"`
	LastUsed     *string `json:"lastUsed"`
	UseCount     int     `json:"useCount"`
	Preview      string  `json:"preview,omitempty"`
	SecretLength int     `json:"secretLength,omitempty"`
	CaughtVia    string  `json:"caughtVia,omitempty"`
	Field        string  `json:"field,omitempty"`
	Project      string  `json:"project,omitempty"`
}

type evidence struct {
	preview      string
	secretLength int
	caughtVia    string
	field        string
	project      string
}

// errVaultUnreadable: vault.db EXISTS but cannot be read or parsed. Distinct from "no
// vault yet", which is a legitimate empty state on a fresh install (#209). Parity with
// lib/vault.ts's VaultUnreadableError.
var errVaultUnreadable = errors.New("vault.db exists but could not be read")

// Copy the damaged vault aside ONCE before anything else touches it, so a user with a
// partially readable file still has something to bring to support. Best-effort: if
// preserving fails we still refuse to proceed, never the other way round.
func preserveDamaged() {
	dir := zenuxDir()
	base := filepath.Base(dbFile())
	if ents, err := os.ReadDir(dir); err == nil {
		for _, e := range ents {
			if strings.HasPrefix(e.Name(), base+".corrupt.") {
				return // one sidecar is a rescue; one per call is a disk-filling loop
			}
		}
	}
	raw, err := os.ReadFile(dbFile())
	if err != nil {
		return
	}
	_ = os.WriteFile(fmt.Sprintf("%s.corrupt.%d", dbFile(), time.Now().UnixMilli()), raw, 0o600)
}

// #209: this used to swallow every failure into an empty map ("corrupt -> empty, same as
// vault.ts"). Both runtimes were wrong in the same way: because issue() is load -> mutate
// -> save, the next tokenization wrote a one-entry vault over the damaged file, atomically
// and durably, killing every ZNXR_ token already in the user's files. A missing file is
// still legitimately empty; anything else is damage and must not be written over.
func loadDB() (map[string]entry, error) {
	db := map[string]entry{}
	if _, err := os.Stat(dbFile()); os.IsNotExist(err) {
		return db, nil // fresh install
	}
	raw, err := os.ReadFile(dbFile())
	if err != nil {
		return nil, errVaultUnreadable
	}
	if len(bytes.TrimSpace(raw)) == 0 {
		preserveDamaged()
		return nil, errVaultUnreadable
	}
	if err := json.Unmarshal(raw, &db); err != nil {
		preserveDamaged()
		return nil, errVaultUnreadable
	}
	return db, nil
}

// Temp file + fsync + rename: rename is atomic on the same filesystem, so a reader never
// observes a partial write, and a crash/full-disk mid-write leaves the prior vault.db intact
// instead of a truncated one (#116). Byte-compatible with vault.ts's save().
// Returns whether the vault actually reached disk (#266). Every failure here used to be a
// silent `return`, and the caller took the resulting token as sealed — so on an unwritable
// ~/.zenux the hook wrote a ZNXR_ token into the user's file while the plaintext was stored
// NOWHERE. That is not a missed interception, it is destruction of the user's credential, and
// it is the precise outcome issueLocked's own #209 comment says must never happen.
func saveDB(db map[string]entry) bool {
	if err := ensureZenuxDir(); err != nil {
		return false
	}
	b, err := json.MarshalIndent(db, "", "  ")
	if err != nil {
		return false
	}
	tmp := fmt.Sprintf("%s.tmp.%d", dbFile(), os.Getpid())
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return false
	}
	if _, err := f.Write(b); err != nil {
		f.Close()
		_ = os.Remove(tmp)
		return false
	}
	if err := f.Sync(); err != nil {
		f.Close()
		_ = os.Remove(tmp)
		return false
	}
	f.Close()
	if err := os.Rename(tmp, dbFile()); err != nil {
		_ = os.Remove(tmp)
		return false
	}
	return true
}

func nowISO() string { return time.Now().UTC().Format("2006-01-02T15:04:05.000Z") }

// Issue (or reuse) a token for a secret. Same secret -> same token; evidence recorded on
// first issue. allowedHost binds at interception (nil => proxy TOFU).
//
// Re-issue UPGRADES a weaker entry instead of discarding the better one (#195) — MUST stay
// behaviourally identical to issue() in ../lib/vault.ts, since the Node PostToolUse hook and
// this Go PreToolUse hook write the same vault.db and either can be the one that sees a given
// secret first. Evidence sits outside the AAD and is just filled in; allowedHost is inside it
// (#115) and so requires a verified re-seal. A non-null host is never re-pointed, and `typ` is
// never changed (it is in the AAD and gates the private-key refusal, #68).
// The whole load-modify-save runs under the cross-process lock (#116). Split in two because a
// Go closure cannot return from its enclosing function, and the body has several early exits.
//
// The #195 upgrade path makes the lock stricter than it looks: it READS an entry, decrypts it,
// and writes back a re-sealed ciphertext. An interleaved writer between that read and that
// write would leave `enc` sealed against metadata that no longer matches — a permanently
// unresolvable token. Read and write have to be in the same critical section.
func issue(secret, typ string, allowedHost *string, ev evidence) string {
	var tok string
	withLock(func() { tok = issueLocked(secret, typ, allowedHost, ev) })
	return tok
}

func issueLocked(secret, typ string, allowedHost *string, ev evidence) string {
	tok := tokenFor(secret)
	db, err := loadDB()
	if err != nil {
		// Refusing to seal is recoverable; overwriting the vault is not (#209). Returning
		// the token unsealed would be worse than either — it would put a ZNXR_ string into
		// the user's file with no plaintext stored anywhere — so callers must treat an
		// empty return as "do not tokenize".
		return ""
	}
	e, ok := db[tok]
	if !ok {
		enc, err := encryptSecret(secret, aadFor(tok, typ, allowedHost))
		if err != nil {
			// #266: this is where an unwritable ~/.zenux actually lands — the vault key
			// cannot be created, so there is nothing to encrypt with. Returning `tok` here
			// spliced a ZNXR_ token into the user's file with the plaintext stored NOWHERE:
			// the credential destroyed by the tool meant to protect it, and the exact
			// outcome the #209 comment below says must never happen. Empty means "do not
			// tokenize" — the caller leaves the secret alone and warns the user.
			return ""
		}
		db[tok] = entry{
			Token: tok, Type: typ, Enc: enc, AllowedHost: allowedHost, AAD: 1,
			Created: nowISO(), LastUsed: nil, UseCount: 0,
			Preview: ev.preview, SecretLength: ev.secretLength,
			CaughtVia: ev.caughtVia, Field: ev.field, Project: ev.project,
		}
		if !saveDB(db) {
			// #266: the plaintext is not on disk, so handing back a token would splice a
			// ZNXR_ string into the user's file that resolves to nothing — their credential,
			// destroyed by the tool that exists to protect it. An empty return is the
			// contract for "do not tokenize"; the caller leaves the secret in place and
			// tells the user the call went out unprotected. Unprotected is recoverable.
			// Destroyed is not.
			return ""
		}
		return tok
	}

	changed := false

	if e.AllowedHost == nil && allowedHost != nil && *allowedHost != "" {
		var aad []byte
		if e.AAD == 1 {
			aad = aadFor(e.Token, e.Type, e.AllowedHost)
		}
		plain, err := decryptSecret(e.Enc, aad)
		if err != nil {
			// Tampered (or unreadable): leave the entry EXACTLY as found rather than
			// re-sealing an attacker's edit into a valid one. Mirrors bindHost()/resolve().
			appendEvent(event{Event: "VAULT_TAMPERED", Tool: "vault", Token: tok,
				Meta: "entry failed authentication on re-issue — not upgraded, left as found"})
			return tok
		}
		enc, err := encryptSecret(plain, aadFor(e.Token, e.Type, allowedHost))
		if err != nil {
			return tok
		}
		e.Enc = enc
		e.AllowedHost = allowedHost
		e.AAD = 1
		changed = true
	}

	if e.Preview == "" && ev.preview != "" {
		e.Preview = ev.preview
		changed = true
	}
	if e.SecretLength == 0 && ev.secretLength != 0 {
		e.SecretLength = ev.secretLength
		changed = true
	}
	if e.CaughtVia == "" && ev.caughtVia != "" {
		e.CaughtVia = ev.caughtVia
		changed = true
	}
	if e.Field == "" && ev.field != "" {
		e.Field = ev.field
		changed = true
	}
	if e.Project == "" && ev.project != "" {
		e.Project = ev.project
		changed = true
	}

	if changed {
		db[tok] = e
		// Best effort on purpose: this only refreshes metadata (lastUsed, project) on an
		// entry whose ciphertext is already on disk. A failed write here loses a statistic,
		// not a credential, so the token stays valid — unlike the new-entry path above.
		_ = saveDB(db)
	}
	return tok
}
