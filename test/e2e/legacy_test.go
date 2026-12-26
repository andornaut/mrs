package e2e

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/andornaut/mrs/internal/crypto"
)

// gcm builds the AEAD that a vault file is sealed with. Fixtures do not use
// mrs's own crypto package, so that they pin the file format.
func gcm(t *testing.T, password, salt string, iterations int) cipher.AEAD {
	t.Helper()
	k, err := pbkdf2.Key(sha256.New, password, []byte(salt), iterations, 32)
	if err != nil {
		t.Fatalf("failed to derive the fixture key: %s", err)
	}
	block, err := aes.NewCipher(k)
	if err != nil {
		t.Fatalf("failed to build the fixture cipher: %s", err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		t.Fatalf("failed to build the fixture cipher: %s", err)
	}
	return aead
}

// encrypt returns a vault file's contents, encrypted under a key derived with
// the given salt and iteration count.
func encrypt(t *testing.T, plaintext, password, salt string, iterations int) []byte {
	t.Helper()
	aead := gcm(t, password, salt, iterations)
	nonce := make([]byte, aead.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		t.Fatalf("failed to encrypt the fixture: %s", err)
	}
	return aead.Seal(nonce, nonce, []byte(plaintext), nil)
}

// decrypts reports whether a vault file can be decrypted with a key derived the
// given way.
func decrypts(t *testing.T, path, password, salt string, iterations int) bool {
	t.Helper()
	aead := gcm(t, password, salt, iterations)
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("failed to read %s: %s", path, err)
	}
	n := aead.NonceSize()
	if len(b) < n {
		return false
	}
	_, err = aead.Open(nil, b[:n], b[n:], nil)
	return err == nil
}

// writeVaultFile writes a vault file without mrs, which cannot write one as an
// older release did, and returns its path.
func (l *lab) writeVaultFile(filename, password, contents, salt string, iterations int) string {
	l.t.Helper()
	if err := os.MkdirAll(l.VaultDir(), 0700); err != nil {
		l.t.Fatalf("failed to create %s: %s", l.VaultDir(), err)
	}
	p := filepath.Join(l.VaultDir(), filename)
	if err := os.WriteFile(p, encrypt(l.t, contents, password, salt, iterations), 0600); err != nil {
		l.t.Fatalf("failed to write %s: %s", p, err)
	}
	return p
}

// oldIterations is the iteration count of vaults written by earlier releases.
const oldIterations = 4096

func TestAVaultAtTheOldIterationCountIsNotRead(t *testing.T) {
	l := newLab(t)
	salt := strings.Repeat("a", 32)
	p := l.writeVaultFile("personal."+salt, "a password", "a key\na-value\n", salt, oldIterations)
	pwFile := l.PasswordFile("pw", "a password")

	// Reporting a wrong password could make the owner give up on a vault that
	// v0.1.7 can still recover.
	l.Run("export", "-v", "personal", "-p", pwFile).
		AssertFailed().
		AssertStderr("key derivation that mrs no longer reads").
		AssertStderr("v0.1.7").
		AssertNoOutput("failed to decrypt")

	wrongFile := l.PasswordFile("wrong", "a different password")
	l.Run("export", "-v", "personal", "-p", wrongFile).
		AssertFailed().
		AssertStderr("failed to decrypt").
		AssertNoOutput("key derivation")

	// An older release must still be able to open it.
	if !decrypts(t, p, "a password", salt, oldIterations) {
		t.Fatal("expected the vault file to be left untouched")
	}
}

// currentIterations repeats crypto.CurrentIterations on purpose: a fixture built
// from that constant would follow a change to it, and no test would show that
// vaults already written had become unreadable.
const currentIterations = 600000

func TestAVaultIsStillReadAtTheIterationCountAlreadyWritten(t *testing.T) {
	l := newLab(t)
	salt := strings.Repeat("d", 32)
	l.writeVaultFile("personal."+salt, "a password", "a key\na-value\n", salt, currentIterations)
	pwFile := l.PasswordFile("pw", "a password")

	// Raising the count changes the file format, so it needs a migration, not an
	// edit to this test.
	l.Run("export", "-v", "personal", "-p", pwFile).
		AssertOK().
		AssertStdoutExactly("a key\na-value\n")
}

func TestAPasswordThatEndsInANewlineIsStillAccepted(t *testing.T) {
	// Earlier releases did not trim the newline that ends a password file, so
	// they encrypted the vault with it included.
	for _, tt := range []struct{ name, ending string }{
		{"LF", "\n"},
		{"CRLF", "\r\n"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			l := newLab(t)
			salt := strings.Repeat("b", 32)
			l.writeVaultFile("personal."+salt, "a password"+tt.ending, "a key\na-value\n", salt, crypto.CurrentIterations)
			pwFile := l.PasswordFile("pw", "a password"+tt.ending)

			l.Run("export", "-v", "personal", "-p", pwFile).
				AssertOK().
				AssertStdoutExactly("a key\na-value\n").
				AssertStderr("ends in a newline")

			// An edit that changes nothing still saves such a vault, which
			// re-encrypts it with the trimmed password.
			l.Run("edit", "-v", "personal", "-p", pwFile).AssertOK()
			l.Run("export", "-v", "personal", "-p", pwFile).
				AssertOK().
				AssertNoOutput("ends in a newline")
		})
	}
}

// A copy beside the vault would still open with the old password after
// change-password.
func TestASaveWritesNoCopyOfTheVault(t *testing.T) {
	l := newLab(t)
	pwFile := l.seedVault("personal", "a password", "a key\nfirst-value\n")
	vaultPath := l.VaultPath("personal")
	l.editorWrites("a key\nsecond-value\n")

	l.Run("edit", "-v", "personal", "-p", pwFile).AssertOK()

	assertFileMode(t, vaultPath, 0600)
	// Sorted, because whether the vault or its lock comes first depends on the
	// vault's salt.
	want := []string{filepath.Base(vaultPath), "personal.lock"}
	slices.Sort(want)
	got := l.Vaults()
	slices.Sort(got)
	if !slices.Equal(got, want) {
		t.Fatalf("after a save got %v, want %v", got, want)
	}
}

func TestALeftoverTemporaryFileIsRemovedOnSave(t *testing.T) {
	l := newLab(t)
	pwFile := l.seedVault("personal", "a password", "a key\na-value\n")
	vaultPath := l.VaultPath("personal")
	stale := vaultPath + ".123456.tmp"
	if err := os.WriteFile(stale, []byte("stale"), 0600); err != nil {
		t.Fatalf("failed to write %s: %s", stale, err)
	}

	l.editorAppends("b key\nb-value\n")
	l.Run("edit", "-v", "personal", "-p", pwFile).AssertOK()

	assertNotExists(t, stale)
	l.Run("vault", "ls").AssertOK().AssertStdoutEquals("personal")
}
