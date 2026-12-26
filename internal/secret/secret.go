package secret

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"regexp"
	"sync"

	"github.com/andornaut/mrs/internal/crypto"
	"github.com/andornaut/mrs/internal/prompt"
	"github.com/andornaut/mrs/internal/vault"
)

// Count returns a number of secrets as a report words it, singular or plural.
func Count(n int) string {
	if n == 1 {
		return "1 secret"
	}
	return fmt.Sprintf("%d secrets", n)
}

// Add opens an editor on an empty file, adds the secrets it saves to the vault,
// and returns how many there were.
func Add(v vault.UnlockedVault) (int, error) {
	b, stale, err := readSecretsForSave(v)
	if err != nil {
		return 0, err
	}
	defer b.Wipe()

	nb, err := editSecrets(nil)
	if err != nil {
		return 0, err
	}
	defer saving.Unlock()
	defer nb.Wipe()
	if nb.Len() == 0 && !stale {
		return 0, nil
	}

	if err := save(v, b.Combined(nb)); err != nil {
		return 0, err
	}
	return nb.Len(), nil
}

// EditOutcome is what an edit session came to.
type EditOutcome int

const (
	// Saved means the edited secrets were written to the vault.
	Saved EditOutcome = iota
	// Unchanged means the editor left the secrets as they were, so nothing was
	// written. A GUI editor started without its wait flag also ends here.
	Unchanged
	// Cancelled means the user declined to empty the vault.
	Cancelled
)

// Edit opens an editor on the vault's secrets and saves what it changed.
// assumeYes accepts emptying the vault without asking.
func Edit(assumeYes bool, v vault.UnlockedVault) (EditOutcome, error) {
	b, stale, err := readSecretsForSave(v)
	if err != nil {
		return 0, err
	}
	defer b.Wipe()
	before := b.Len()

	current := b.Bytes()
	defer crypto.Wipe(current)
	edited, err := editSecrets(current)
	if err != nil {
		return 0, err
	}
	defer saving.Unlock()
	defer edited.Wipe()
	after := edited.Bytes()
	unchanged := bytes.Equal(after, current)
	crypto.Wipe(after)
	if unchanged && !stale {
		return Unchanged, nil
	}

	if before > 0 && edited.Len() == 0 {
		msg := fmt.Sprintf("Delete %s, leaving vault %s empty?", Count(before), v)
		// So that a signal does not wait for the answer. The user deleted every
		// secret, so no text is lost.
		saving.Unlock()
		confirmed, err := prompt.Confirm(assumeYes, msg)
		saving.Lock()
		if err != nil {
			return 0, err
		}
		if !confirmed {
			return Cancelled, nil
		}
	}

	if err := save(v, edited); err != nil {
		return 0, err
	}
	return Saved, nil
}

// saving is held from when the editor returns until the secrets typed in it are
// written to a vault.
var saving sync.Mutex

// FinishSave waits for a save in progress and keeps another from starting. The
// signal handler calls it before it removes the editor's file and exits, so
// that closing the terminal just after leaving the editor does not discard what
// was typed. It does not wait for an open editor or an unanswered question. It
// never releases saving, so the process must exit after it.
func FinishSave() { saving.Lock() }

// save warns about duplicate keys and writes the secrets to the vault. What
// cannot be written there is kept, encrypted, in a file that the error names.
// The caller holds saving.
func save(v vault.UnlockedVault, b *secretList) error {
	warnDuplicateKeys(b)
	out := b.Bytes()
	defer crypto.Wipe(out)
	err := v.Write(out)
	if err == nil {
		return nil
	}
	p, keepErr := v.WriteUnsaved(out)
	if keepErr != nil {
		return fmt.Errorf("vault %s was not saved, and your changes are lost: %w", v, errors.Join(err, keepErr))
	}
	return fmt.Errorf("vault %s was not saved: %w. Your changes are in %s, encrypted with the vault's password. "+
		"Read that file with \"mrs export --file\", or copy it over the vault, before you log out or restart",
		v, err, p)
}

// warnDuplicateKeys warns about each key that several secrets share. The list is
// sorted, so they sit within a run of keys that differ only in case. A map keyed
// by string would be simpler, but would leave copies of the keys that cannot be
// wiped.
func warnDuplicateKeys(b *secretList) {
	for i := 0; i < len(b.secrets); {
		j := i + 1
		for j < len(b.secrets) && compareFold(b.secrets[i].Key(), b.secrets[j].Key()) == 0 {
			j++
		}
		warnDuplicateKeysInRun(b.secrets[i:j])
		i = j
	}
}

// warnDuplicateKeysInRun warns about exactly equal keys within one run of keys
// that differ only in case. Equal keys need not be adjacent in it: the sort is
// stable, so one that differs in case can sit between them.
func warnDuplicateKeysInRun(run []secret) {
	if len(run) < 2 {
		return
	}
	counted := make([]bool, len(run))
	for a, s := range run {
		if counted[a] {
			continue
		}
		n := 1
		for c := a + 1; c < len(run); c++ {
			if !counted[c] && bytes.Equal(s.Key(), run[c].Key()) {
				counted[c] = true
				n++
			}
		}
		if n > 1 {
			fmt.Fprintf(os.Stderr, "Warning: %d secrets share the key %q\n", n, s.Key())
		}
	}
}

// Import returns the contents of an import file as a save writes them. It warns
// about duplicate keys as a save does, and refuses contents that mrs could not
// read back. The caller wipes both slices.
func Import(b []byte) ([]byte, error) {
	parsed, err := parseSecrets(b)
	if err != nil {
		return nil, err
	}
	defer parsed.Wipe()
	warnDuplicateKeys(parsed)
	return parsed.Bytes(), nil
}

// Search returns the vault's secrets that match r, as a vault is written, and
// how many matched. The caller wipes the returned slice.
func Search(r *regexp.Regexp, includeValues bool, v vault.UnlockedVault) ([]byte, int, error) {
	b, err := readSecrets(v)
	if err != nil {
		return nil, 0, err
	}
	defer b.Wipe()

	matched := b.Search(r, includeValues)
	// Bytes copies, so the result survives the deferred wipe.
	return matched.Bytes(), matched.Len(), nil
}
