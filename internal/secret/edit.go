package secret

import (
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

// readSecretsForSave is readSecrets that also returns the stale result of
// DecryptForSave.
func readSecretsForSave(v vault.UnlockedVault) (*secretList, bool, error) {
	plaintext, stale, err := v.DecryptForSave()
	if err != nil {
		return nil, false, err
	}
	defer crypto.Wipe(plaintext)
	b, err := parseSecrets(plaintext)
	if err != nil {
		return nil, false, err
	}
	return b, stale, nil
}

// editSecrets opens an editor on content and returns the secrets it saves. When
// it succeeds it has locked saving, and the caller unlocks it once those
// secrets are saved or need not be.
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
	saving.Lock()
	edited, err := readEdited(p)
	if err != nil {
		saving.Unlock()
		return nil, err
	}
	return edited, nil
}

func readEdited(p string) (*secretList, error) {
	b, err := os.ReadFile(p)
	if err != nil {
		// The editor moved or removed the file. The bare error would name only a
		// temporary path the user has never seen.
		return nil, fmt.Errorf("could not read back the file the editor was given: %w", err)
	}
	defer crypto.Wipe(b)
	return parseSecrets(b)
}
