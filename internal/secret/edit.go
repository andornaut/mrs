package secret

import (
	"bytes"
	"fmt"
	"os"

	"github.com/andornaut/mrs/internal/crypto"
	"github.com/andornaut/mrs/internal/fs"
	"github.com/andornaut/mrs/internal/prompt"
	"github.com/andornaut/mrs/internal/vault"
)

func readSecrets(v vault.UnlockedVault) (*secretList, error) {
	b, _, err := readSecretsForSave(v)
	return b, err
}

// readSecretsForSave is readSecrets for a caller that skips saving a vault it
// did not change. stale reports that the vault must be saved regardless: it
// opened only with a password a save replaces, or it holds secrets in a shape
// other than the one a save writes, as an import does until it is next saved.
func readSecretsForSave(v vault.UnlockedVault) (*secretList, bool, error) {
	plaintext, stale, err := v.DecryptForSave()
	if err != nil {
		return nil, false, err
	}
	// parseSecrets copies what it keeps, so the vault's own plaintext is wiped
	// here rather than left for the secretList's owner to remember.
	defer crypto.Wipe(plaintext)
	b, err := parseSecrets(plaintext)
	if err != nil {
		return nil, false, err
	}
	written := b.Bytes()
	defer crypto.Wipe(written)
	return b, stale || !bytes.Equal(written, plaintext), nil
}

func editSecrets(content []byte) (*secretList, error) {
	p, err := fs.WriteTempFile(content)
	if err != nil {
		return nil, err
	}
	defer func() {
		_ = os.Remove(p)
	}()

	if err = prompt.Editor(p); err != nil {
		return nil, err
	}
	b, err := os.ReadFile(p)
	if err != nil {
		// Say that the file being read back is the one the editor was given. An
		// editor is expected to save over that file, so a read that fails here
		// is one that moved or removed it instead, and the bare error names a
		// temporary path the user has never seen.
		return nil, fmt.Errorf("could not read back the file the editor was given: %w", err)
	}
	defer crypto.Wipe(b)
	return parseSecrets(b)
}
