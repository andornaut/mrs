package vault

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/andornaut/mrs/internal/config"
	"github.com/andornaut/mrs/internal/crypto"
	"github.com/andornaut/mrs/internal/fs"
)

// Vault is a secrets store, held as the path of the file it is stored in. The
// zero value names no vault, and is what every function here returns alongside
// an error.
type Vault string

// Name returns the name of the vault
func (v Vault) Name() string {
	if v == "" {
		return ""
	}
	name, _, _ := strings.Cut(v.basename(), ".")
	return name
}

// Salt returns the salt from the vault's filename, or the empty string if it
// carries none.
func (v Vault) Salt() string {
	_, salt, _ := strings.Cut(v.basename(), ".")
	return salt
}

// Path returns the absolute file path to the vault
func (v Vault) Path() string {
	return string(v)
}

// String returns what a report calls the vault: its name when it sits in the
// vault directory, and its path otherwise. A vault named by path may share its
// name with one in the vault directory, so a report that gave only the name
// would not say which of the two was read or written.
func (v Vault) String() string {
	if v == "" {
		return ""
	}
	if dir, err := config.VaultDir(); err == nil && filepath.Dir(v.Path()) == dir {
		return v.Name()
	}
	return v.Path()
}

// Unlocked returns an UnlockedVault
func (v Vault) Unlocked(password []byte) UnlockedVault {
	return UnlockedVault{v, password}
}

// resolved returns the vault a symlink points to, which is the file
// WriteFileAtomic replaces, or v itself when v is not a symlink or its target
// does not resolve. A vault that is not itself a symlink is left as it is,
// even in a directory reached through one: a lock is taken on an inode, so a
// directory reached by two paths still yields one lock. One that is resolves
// in full, as WriteFileAtomic resolves it.
func (v Vault) resolved() Vault {
	if fi, err := os.Lstat(v.Path()); err != nil || fi.Mode()&os.ModeSymlink == 0 {
		return v
	}
	target, err := filepath.EvalSymlinks(v.Path())
	if err != nil {
		return v
	}
	return Vault(target)
}

func (v Vault) basename() string {
	return filepath.Base(v.Path())
}

// UnlockedVault is a vault that can be read from and written to
type UnlockedVault struct {
	Vault

	password []byte
}

// Decrypt returns the vault's plaintext. The caller owns the returned slice and
// is responsible for wiping it. It is returned rather than wrapped in a reader
// so that no copy of the plaintext exists without an owner that can wipe it: a
// bytes.Reader hides the buffer it reads from, and nothing could reach it.
func (v *UnlockedVault) Decrypt() ([]byte, error) {
	b, _, err := v.DecryptForSave()
	return b, err
}

// DecryptForSave is Decrypt for a caller that skips saving a vault it did not
// change. stale reports that the vault must be saved regardless, because it
// opened only with a password that a save replaces.
func (v *UnlockedVault) DecryptForSave() (plaintext []byte, stale bool, err error) {
	b, err := os.ReadFile(v.Path())
	if err != nil {
		return nil, false, err
	}
	salt := v.Salt()
	if salt == "" {
		// A vault's key is derived from the salt in its filename, so there is
		// nothing to decrypt with. findVaults rejects such a file, so reaching
		// here means a Vault was built from a path directly.
		return nil, false, fmt.Errorf("vault %s has no salt in its filename", v)
	}
	decrypted, err := crypto.Decrypt(b, v.password, salt)
	if err != nil {
		// CLEANUP (added 2026-08-13): vaults created with --password-file
		// before trailing newlines were trimmed may include the newline in
		// their password. Retry with it re-appended; saving re-encrypts with
		// the trimmed password. Removable once every such vault has been saved
		// at least once, which the warning below asks the user to do.
		for _, suffix := range []string{"\n", "\r\n"} {
			// Sized exactly, so that appending the suffix cannot reallocate
			// and abandon an unwipeable copy of the password.
			legacyPassword := make([]byte, 0, len(v.password)+len(suffix))
			legacyPassword = append(legacyPassword, v.password...)
			legacyPassword = append(legacyPassword, suffix...)
			decrypted, err = crypto.Decrypt(b, legacyPassword, salt)
			crypto.Wipe(legacyPassword)
			if err == nil {
				stale = true
				warnf("vault %s was encrypted with a password that ends in a newline. "+
					"It will be re-encrypted with the trimmed password the next time you save it.",
					v)
				break
			}
		}
	}
	if err != nil {
		// Asked only once every derivation has failed, so that an old vault is
		// not reported as a mistyped password. The two are the same failure to
		// AES-GCM and nothing else tells them apart.
		if crypto.SealedAtOldIterations(b, v.password, salt) {
			return nil, false, fmt.Errorf(
				"vault %s was written at a key derivation that mrs no longer reads. "+
					"Your password is correct: open and save the vault with mrs v0.1.7, "+
					"which re-encrypts it at the derivation mrs reads now", v)
		}
		return nil, false, fmt.Errorf("failed to decrypt vault %s", v)
	}
	return decrypted, stale, nil
}

// Write encrypts plaintext into the vault. The caller owns plaintext and is
// responsible for wiping it.
func (v *UnlockedVault) Write(plaintext []byte) error {
	ciphertext, err := crypto.Encrypt(plaintext, v.password, v.Salt())
	if err != nil {
		return fmt.Errorf("failed to encrypt secrets, so vault %s is unchanged", v)
	}

	// Remove leftover temporary files from previously interrupted writes.
	// Callers hold the vault's exclusive lock, so any matching file is stale.
	// They are beside the target of a symlinked vault, where the write goes.
	_ = fs.RemoveTempFiles(v.resolved().Path())

	if err := fs.WriteFileAtomic(v.Path(), ciphertext, 0600); err != nil {
		if errors.Is(err, fs.ErrDirSync) {
			// The vault was written and renamed; only the durability-hardening
			// directory sync failed, so warn instead of failing the save.
			warnf("vault %s was saved but %s", v, err)
			return nil
		}
		return err
	}
	return nil
}

// Wipe wipes the vault's password from memory.
func (v *UnlockedVault) Wipe() {
	crypto.Wipe(v.password)
}
