package e2e

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// tamper rewrites the file at path through f and returns its old contents.
func tamper(t *testing.T, path string, f func([]byte) []byte) []byte {
	t.Helper()
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("failed to read %s: %s", path, err)
	}
	if err := os.WriteFile(path, f(bytes.Clone(before)), 0600); err != nil {
		t.Fatalf("failed to write %s: %s", path, err)
	}
	return before
}

func TestTheVaultFileGivesAwayNothing(t *testing.T) {
	l := newLab(t)
	l.seedVault("personal", "a password",
		"my bank\naccount: 12345678\npin: 4321\n\nmy email\npassword: hunter2\n")

	b := readFile(t, l.VaultPath("personal"))
	for _, secret := range []string{"12345678", "4321", "hunter2", "my bank", "my email", "a password"} {
		if strings.Contains(b, secret) {
			t.Errorf("expected the vault file not to contain %q", secret)
		}
	}
}

func TestSavingTheSameSecretsTwiceWritesDifferentBytes(t *testing.T) {
	l := newLab(t)
	pwFile := l.seedVault("personal", "a password", "a key\na value\n")
	path := l.VaultPath("personal")

	// An edit that changes nothing is not saved, so the secrets are changed and
	// changed back. The salt, and so the key, stays the same.
	first := readFile(t, path)
	l.editorWrites("another key\nanother value\n")
	l.Run("edit", "-v", "personal", "-p", pwFile).AssertOK()
	l.editorWrites("a key\na value\n")
	l.Run("edit", "-v", "personal", "-p", pwFile).AssertOK()
	second := readFile(t, path)

	// Identical bytes would mean a reused nonce, which breaks AES-GCM.
	if first == second {
		t.Fatal("expected each save to write different bytes")
	}
	if len(first) != len(second) {
		t.Fatalf("expected the same length for the same plaintext, got %d and %d", len(first), len(second))
	}
	l.Run("export", "-v", "personal", "-p", pwFile).
		AssertOK().
		AssertStdoutExactly("a key\na value\n")
}

// Without its own salt, a vault would share its key with every other vault that
// has the same password.
func TestEachVaultGetsItsOwnSalt(t *testing.T) {
	l := newLab(t)
	l.addVault("first", "a password")
	l.addVault("second", "a password")

	first := filepath.Ext(l.VaultPath("first"))
	if second := filepath.Ext(l.VaultPath("second")); first == second {
		t.Fatalf("expected two vaults to have different salts, both have %q", first)
	}
}

func TestADamagedVaultIsRefusedRatherThanGuessedAt(t *testing.T) {
	l := newLab(t)
	pwFile := l.seedVault("personal", "a password", "a key\nthe-secret-value\n")
	path := l.VaultPath("personal")

	// Other damage is tested in internal/crypto, which derives the key once
	// rather than per case.
	damage := map[string]func([]byte) []byte{
		"one bit":   func(b []byte) []byte { b[len(b)/2] ^= 0x01; return b },
		"truncated": func(b []byte) []byte { return b[:len(b)/2] },
	}
	for name, f := range damage {
		before := tamper(t, path, f)

		l.Run("export", "-v", "personal", "-p", pwFile).
			AssertFailed().
			AssertStderr("failed to decrypt").
			AssertNoOutput("the-secret-value")

		if err := os.WriteFile(path, before, 0600); err != nil {
			t.Fatalf("failed to restore the vault after %s: %s", name, err)
		}
	}

	l.Run("export", "-v", "personal", "-p", pwFile).
		AssertOK().
		AssertStdoutExactly("a key\nthe-secret-value\n")

	tamper(t, path, damage["truncated"])
	l.Run("search", "-v", "personal", "-p", pwFile, "a key").
		AssertFailed().
		AssertStderr("failed to decrypt").
		AssertNoOutput("the-secret-value")
}

func TestAWrongPasswordRevealsNothingAboutTheSecrets(t *testing.T) {
	l := newLab(t)
	l.seedVault("personal", "a password", "my bank\npin: 4321\n")

	// A near miss must be answered exactly as a wild guess is.
	answers := make([]string, 0, 4)
	for _, guess := range []string{"a passwore", "a passwor", "a password ", "entirely different"} {
		r := l.Run("export", "-v", "personal", "-p", l.PasswordFile("guess.pw", guess)).
			AssertFailed().
			AssertNoOutput("4321").
			AssertNoOutput("my bank")
		answers = append(answers, r.Stderr)
	}
	for _, got := range answers[1:] {
		if got != answers[0] {
			t.Fatalf("expected every wrong password to be answered alike, got %q and %q", answers[0], got)
		}
	}
}
