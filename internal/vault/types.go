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

// Vault is the path of a vault file. The zero value names no vault, and is what
// functions here return alongside an error.
type Vault string

// Name returns the vault's name, the part of its filename before the salt.
func (v Vault) Name() string {
	if v == "" {
		return ""
	}
	name, _, _ := strings.Cut(v.basename(), ".")
	return name
}

// salt returns the salt from the vault's filename, or the empty string if it
// carries none.
func (v Vault) salt() string {
	_, salt, _ := strings.Cut(v.basename(), ".")
	return salt
}

// Path returns the path of the vault's file.
func (v Vault) Path() string {
	return string(v)
}

// String returns what a report calls the vault: its name when it is in the
// vault directory, and otherwise its path, because a vault elsewhere may share
// its name with one in the vault directory.
func (v Vault) String() string {
	if v == "" {
		return ""
	}
	if dir, err := config.VaultDir(); err == nil && filepath.Dir(v.Path()) == dir {
		return v.Name()
	}
	return v.Path()
}

// Unlocked pairs the vault with password, without checking it.
func (v Vault) Unlocked(password []byte) UnlockedVault {
	return UnlockedVault{v, password}
}

// resolved returns the vault a symlink points to, which is the file
// WriteFileAtomic replaces, or v itself when v is not a symlink or does not
// resolve. A symlink in v's directory path needs no resolving: both paths reach
// the same lock file.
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

// UnlockedVault is a vault with a password to read and write it with.
type UnlockedVault struct {
	Vault

	password []byte
}

// Decrypt returns the vault's plaintext, which the caller must wipe.
func (v *UnlockedVault) Decrypt() ([]byte, error) {
	b, _, err := v.DecryptForSave()
	return b, err
}

// DecryptForSave is Decrypt for a caller that skips saving a vault it did not
// change. stale reports that the vault must be saved regardless, to replace the
// password it opened with.
func (v *UnlockedVault) DecryptForSave() (plaintext []byte, stale bool, err error) {
	b, err := os.ReadFile(v.Path())
	if err != nil {
		return nil, false, err
	}
	salt := v.salt()
	if salt == "" {
		// findVaults and AtPath refuse such a file, so this Vault was built
		// from a path directly.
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
		// AES-GCM reports an old vault and a wrong password alike, so ask which
		// it was.
		if crypto.SealedAtOldIterations(b, v.password, salt) {
			return nil, false, fmt.Errorf(
				"vault %s was written at a key derivation that mrs no longer reads. "+
					"Your password is correct: open and save the vault with mrs v0.1.7, "+
					"which re-encrypts it at the derivation mrs reads now", v)
		}
		return nil, false, fmt.Errorf("failed to decrypt vault %s: the password is wrong or the file is damaged", v)
	}
	return decrypted, stale, nil
}

// Write encrypts plaintext into the vault. The caller holds the vault's lock,
// and owns and wipes plaintext.
func (v *UnlockedVault) Write(plaintext []byte) error {
	ciphertext, err := crypto.Encrypt(plaintext, v.password, v.salt())
	if err != nil {
		return fmt.Errorf("failed to encrypt secrets, so vault %s is unchanged", v)
	}

	// The caller holds the lock, so any temporary file is left over from an
	// interrupted write.
	_ = fs.RemoveTempFiles(v.resolved().Path())

	if err := fs.WriteFileAtomic(v.Path(), ciphertext, 0600); err != nil {
		if errors.Is(err, fs.ErrDirSync) {
			warnf("vault %s was saved but %s", v, err)
			return nil
		}
		return err
	}
	return nil
}

// WriteUnsaved encrypts plaintext that Write could not save into a file outside
// the vault's directory, and returns its path. The file is named as the vault
// is, so that --file opens it with the same password.
func (v *UnlockedVault) WriteUnsaved(plaintext []byte) (string, error) {
	ciphertext, err := crypto.Encrypt(plaintext, v.password, v.salt())
	if err != nil {
		return "", err
	}
	return fs.WriteKeptFile(v.basename(), ciphertext)
}

// Wipe wipes the vault's password from memory.
func (v *UnlockedVault) Wipe() {
	crypto.Wipe(v.password)
}
