package vault

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/andornaut/mrs/internal/config"
	"github.com/andornaut/mrs/internal/crypto"
	"github.com/andornaut/mrs/internal/fs"
)

// All returns every vault, and warns about the ones mrs cannot read.
func All() ([]Vault, error) {
	return findVaults(true, "")
}

// AllQuiet returns every vault without warnings, for shell completion: a
// warning would land in the line being typed, on every Tab.
func AllQuiet() ([]Vault, error) {
	return findVaults(false, "")
}

// errNotFound reports that no vault has or begins with the given name. Named
// appends a remedy; Exact, whose callers need an existing vault, does not.
var errNotFound = errors.New("not found")

// errNoDefault reports that no vault can be the default because several exist.
// Each caller appends the remedy its own invocation has: --vault exists on the
// content commands but not on "vault default".
var errNoDefault = errors.New("several vaults exist, so there is no default")

// Default returns the vault to use when none is named: the one that
// $MRS_DEFAULT_VAULT_NAME names, or the only vault there is.
func Default() (Vault, error) {
	if name := config.DefaultVaultName(); name != "" {
		// The error names the variable, because the command was given no name.
		if err := validateName(name); err != nil {
			return "", fmt.Errorf("$MRS_DEFAULT_VAULT_NAME: %w", err)
		}
		// Exactly, unlike --vault: a typo in a shell profile that reached
		// another vault as a prefix would go unnoticed.
		vs, err := findVaults(true, name)
		if err != nil {
			return "", err
		}
		if v, ok, err := named(vs, name); ok || err != nil {
			return v, err
		}
		return "", fmt.Errorf(
			"default vault %q not found. $MRS_DEFAULT_VAULT_NAME must name a vault exactly", name)
	}
	vs, err := All()
	if err != nil {
		return "", err
	}
	switch len(vs) {
	case 0:
		// The error names the directory, which may be an unmounted drive's
		// empty mount point.
		dir, err := config.VaultDir()
		if err != nil {
			return "", err
		}
		return "", fmt.Errorf("no vaults found in %s. Run \"mrs vault add <name>\" to add one", dir)
	case 1:
		return vs[0], nil
	}
	return "", fmt.Errorf("%w. Set $MRS_DEFAULT_VAULT_NAME to choose one", errNoDefault)
}

// Named returns the vault that prefix names, or the single vault whose name it
// begins, or the default vault when prefix is empty. It refuses a prefix that
// begins several names, because choosing one could read or write a vault the
// user did not mean.
func Named(prefix string) (Vault, error) {
	if prefix == "" {
		v, err := Default()
		if errors.Is(err, errNoDefault) {
			return "", fmt.Errorf("%w. Use --vault to name one, or set $MRS_DEFAULT_VAULT_NAME", errNoDefault)
		}
		return v, err
	}
	v, matched, err := resolve(prefix)
	if err != nil {
		if errors.Is(err, errNotFound) {
			return "", fmt.Errorf("%w. Run \"mrs vault add <name>\" to add one", err)
		}
		return "", err
	}
	if len(matched) > 1 && v.Name() != prefix {
		// Files that share a name are not told apart by the whole of it.
		if _, _, err := named(matched, v.Name()); err != nil {
			return "", err
		}
		return "", fmt.Errorf("%q begins the name of %d vaults: %s. Use the whole name of the one you mean",
			prefix, len(matched), strings.Join(names(matched), ", "))
	}
	return v, nil
}

// AtPath returns the vault stored at p, inside the vault directory or not. The
// filename must be <name>.<salt>, because the vault's key is derived from the
// salt in it.
func AtPath(p string) (Vault, error) {
	if p == "" {
		return "", errors.New("vault path cannot be empty")
	}
	// Absolute, so that reports and Vault.String name the vault one way.
	abs, err := filepath.Abs(p)
	if err != nil {
		return "", fmt.Errorf("could not resolve vault path %q: %w", p, err)
	}
	// Checked before the file is looked for, so that a path that cannot name a
	// vault is not reported as a missing one.
	if err := validateFilename(filepath.Base(abs)); err != nil {
		return "", fmt.Errorf("%q does not name a vault: %w. A vault file is named <name>.<salt>", p, err)
	}
	if err := validatePath(abs); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return "", fmt.Errorf("vault %q not found", p)
		}
		return "", fmt.Errorf("vault %q cannot be read: %w", p, err)
	}
	return Vault(abs), nil
}

func names(vs []Vault) []string {
	ns := make([]string, 0, len(vs))
	for _, v := range vs {
		ns = append(ns, v.Name())
	}
	return ns
}

// resolve returns the vault named exactly prefix, or else the first whose name
// begins with it, along with every vault that matched, so that a caller can
// refuse an ambiguous prefix.
func resolve(prefix string) (Vault, []Vault, error) {
	if prefix == "" {
		return "", nil, errors.New("vault name cannot be empty")
	}
	vs, err := findVaults(true, prefix)
	if err != nil {
		return "", nil, err
	}
	if vs == nil {
		return "", nil, fmt.Errorf("vault %q %w", prefix, errNotFound)
	}
	v, ok, err := named(vs, prefix)
	if err != nil {
		return "", nil, err
	}
	if ok {
		return v, vs, nil
	}
	return vs[0], vs, nil
}

// named returns the vault in vs whose name is exactly name. A name that several
// files carry, as after copying in a vault from another machine, is an error:
// any choice could read, write or delete the one the user did not mean.
func named(vs []Vault, name string) (Vault, bool, error) {
	var found []Vault
	for _, v := range vs {
		if v.Name() == name {
			found = append(found, v)
		}
	}
	switch len(found) {
	case 0:
		return "", false, nil
	case 1:
		return found[0], true, nil
	}
	paths := make([]string, 0, len(found))
	for _, v := range found {
		paths = append(paths, v.Path())
	}
	return "", false, fmt.Errorf("%d vault files are named %q: %s. "+
		"Read each with \"mrs export --file\", then move or delete all but one",
		len(found), name, strings.Join(paths, ", "))
}

// ChangePassword re-encrypts a vault under a new password.
//
// newPassword is called only once the current password has decrypted the vault,
// so that nobody types a new password for a change that cannot succeed. The
// caller owns both passwords; on success the returned UnlockedVault carries the
// new one.
func ChangePassword(oldPassword []byte, newPassword func() ([]byte, error), v Vault) (UnlockedVault, error) {
	u := v.Unlocked(oldPassword)
	b, err := u.Decrypt()
	if err != nil {
		return UnlockedVault{}, err
	}
	defer crypto.Wipe(b)

	pw, err := newPassword()
	if err != nil {
		return UnlockedVault{}, err
	}
	if err := ValidateNewPassword(pw); err != nil {
		return UnlockedVault{}, err
	}
	u.password = pw
	if err := u.Write(b); err != nil {
		return UnlockedVault{}, err
	}
	return u, nil
}

// nameLocked is a test seam: claimName calls it between taking the lock and
// checking the name again.
var nameLocked = func(string) {}

// claimName takes the lock on name and confirms that no vault holds the name.
// The caller releases the returned unlock once its write is done. Without the
// lock, a concurrent add or rename could leave two vault files with one name:
// their salts differ, so neither write would fail on the other's file.
func claimName(name string) (func(), error) {
	// Checked before the lock only so that a taken name is reported as taken
	// even while its vault is locked. The check under the lock decides.
	if err := requireFreeName(name); err != nil {
		return nil, err
	}
	p, err := toPath(name)
	if err != nil {
		return nil, err
	}
	unlock, err := Vault(p).Lock()
	if err != nil {
		return nil, err
	}
	nameLocked(name)
	if err := requireFreeName(name); err != nil {
		unlock()
		return nil, err
	}
	return unlock, nil
}

// Add adds a vault holding the given contents, which may be empty and which the
// caller has validated.
//
// password is called only once the name is claimed, so that nobody types a
// password for a name that cannot be used. Add owns what it returns and wipes
// it on failure; on success the returned UnlockedVault carries it.
func Add(contents []byte, name string, password func() ([]byte, error)) (UnlockedVault, error) {
	unlock, err := claimName(name)
	if err != nil {
		return UnlockedVault{}, err
	}
	defer unlock()

	pw, err := password()
	if err != nil {
		return UnlockedVault{}, err
	}
	added := false
	defer func() {
		if !added {
			crypto.Wipe(pw)
		}
	}()
	if err = ValidatePassword(pw); err != nil {
		return UnlockedVault{}, err
	}

	salt, err := crypto.Salt()
	if err != nil {
		return UnlockedVault{}, err
	}
	p, err := toPathWithSalt(name, salt)
	if err != nil {
		return UnlockedVault{}, err
	}
	u := Vault(p).Unlocked(pw)
	if err = u.Write(contents); err != nil {
		return UnlockedVault{}, err
	}
	added = true
	return u, nil
}

// Delete deletes a vault, along with its temporary files. The caller holds the
// vault's lock, whose file is left in place.
func Delete(v Vault) error {
	// Resolved before the removal: a symlinked vault's temporary files are
	// beside its target, which cannot be found once the link is gone.
	written := v.resolved().Path()
	if err := os.Remove(v.Path()); err != nil {
		return err
	}
	// Only a warning: the vault is gone, and a temporary file holds ciphertext.
	if err := fs.RemoveTempFiles(written); err != nil {
		warnf("failed to remove temporary files for vault %s: %s", v.Name(), err)
	}
	return nil
}

// Rename renames a vault. The caller holds the source vault's lock; the target
// name is locked here.
func Rename(targetName string, sourceVault Vault) error {
	sourceName := sourceVault.Name()
	if sourceName == targetName {
		return fmt.Errorf("the source and target vault names cannot both be %q", sourceName)
	}
	if err := validateName(targetName); err != nil {
		return err
	}

	// On a case-insensitive filesystem, names that differ only in case share a
	// lock file. The caller already holds it, so taking it again would refuse
	// the rename as locked by another process.
	targetLock, err := toPath(targetName)
	if err != nil {
		return err
	}
	if sameFile(sourceVault.lockPath(), Vault(targetLock).lockPath()) {
		if err = requireFreeName(targetName); err != nil {
			return err
		}
	} else {
		unlock, claimErr := claimName(targetName)
		if claimErr != nil {
			return claimErr
		}
		defer unlock()
	}

	// The target keeps the source's salt, because renaming does not decrypt.
	targetPath, err := toPathWithSalt(targetName, sourceVault.salt())
	if err != nil {
		return err
	}
	// Resolved before the rename, as Delete does.
	written := sourceVault.resolved().Path()
	if err := os.Rename(sourceVault.Path(), targetPath); err != nil {
		return err
	}
	if err := fs.RemoveTempFiles(written); err != nil {
		warnf("failed to remove temporary files for vault %s: %s", sourceName, err)
	}
	return nil
}

// sameFile reports whether a and b are one file, and false when either cannot
// be read.
func sameFile(a, b string) bool {
	fa, err := os.Stat(a)
	if err != nil {
		return false
	}
	fb, err := os.Stat(b)
	if err != nil {
		return false
	}
	return os.SameFile(fa, fb)
}

func warnf(format string, args ...any) {
	fmt.Fprintf(os.Stderr, "Warning: "+format+"\n", args...)
}

// requireFreeName refuses a name that a vault file already carries, whatever
// its salt. A vault mrs cannot read, such as a symlink to an unmounted drive,
// still holds its name.
func requireFreeName(name string) error {
	// findVaults accepts an empty prefix, so it does not refuse an empty name.
	if err := validateName(name); err != nil {
		return err
	}
	vs, err := findVaults(false, name)
	if err != nil {
		return err
	}
	if slices.ContainsFunc(vs, func(v Vault) bool { return v.Name() == name }) {
		return fmt.Errorf("a vault named %q already exists", name)
	}
	return nil
}

// Exact returns the vault named exactly name, or an error that suggests a vault
// whose name begins with it. Commands that re-key, move or delete a vault use
// this rather than Named, so that a prefix cannot reach another vault.
func Exact(name string) (Vault, error) {
	v, _, err := resolve(name)
	if err != nil {
		return "", err
	}
	if name != v.Name() {
		return "", fmt.Errorf("vault %q not found. Did you mean %q?", name, v.Name())
	}
	return v, nil
}

// findVaults returns the vaults whose names begin with prefix, or every vault
// when prefix is empty. It returns nil when there are none.
//
// A vault mrs cannot read is listed too, so that one bad entry neither hides
// the others nor becomes impossible to rename or delete with mrs. warn reports
// such vaults, and stray files, on stderr.
func findVaults(warn bool, prefix string) ([]Vault, error) {
	if prefix != "" {
		if err := validateName(prefix); err != nil {
			return nil, err
		}
	}
	matchedPaths, err := matchVaultFiles(prefix)
	if err != nil {
		return nil, err
	}

	var vs []Vault
	for _, p := range matchedPaths {
		base := filepath.Base(p)
		ext := filepath.Ext(base)
		if ext == lockSuffix || ext == fs.TempSuffix {
			continue
		}
		// Warned about, so that a vault whose file was renamed by hand does not
		// disappear without explanation. Hidden files, such as .DS_Store and
		// editor swap files, are never vaults.
		if err := validateFilename(base); err != nil {
			if warn && !strings.HasPrefix(base, ".") {
				warnf("ignoring %q, because a vault file is named <name>.<salt>", p)
			}
			continue
		}
		if err := validatePath(p); err != nil {
			// Another process deleted it since the directory was read. A
			// symlink whose target is missing is a different error.
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			if warn {
				warnf("vault %s cannot be read: %s", Vault(p).Name(), err)
			}
		}
		vs = append(vs, Vault(p))
	}
	// Ignoring case, as secrets are sorted by key. Stable, so that names
	// differing only in case keep os.ReadDir's byte order.
	slices.SortStableFunc(vs, func(a, b Vault) int {
		return strings.Compare(strings.ToLower(a.Name()), strings.ToLower(b.Name()))
	})
	return vs, nil
}

// matchVaultFiles returns the paths in the vault directory whose filenames
// begin with prefix, in filename order.
//
// filepath.Glob is not used, because it reports a directory it could not read
// as having no matches, which would read as though the vaults were gone.
func matchVaultFiles(prefix string) ([]string, error) {
	dir, err := config.GetVaultDir()
	if err != nil {
		return nil, err
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, fmt.Errorf("could not read the vault directory %q: %w", dir, err)
	}
	var ps []string
	for _, e := range entries {
		if !strings.HasPrefix(e.Name(), prefix) {
			continue
		}
		ps = append(ps, filepath.Join(dir, e.Name()))
	}
	return ps, nil
}

func toPath(n string) (string, error) {
	vaultDir, err := config.GetVaultDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(vaultDir, n), nil
}

func toPathWithSalt(n string, salt string) (string, error) {
	return toPath(n + "." + salt)
}
