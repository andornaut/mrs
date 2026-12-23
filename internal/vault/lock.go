package vault

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/gofrs/flock"
)

// errLockHeld reports that another process holds the vault's lock. It is the
// one lock failure that repairing cannot help with, and ExclusiveLockRepair
// tests for it so that it does not offer a remedy that is not one.
var errLockHeld = errors.New("locked by another process")

// errLockUnusable reports that the vault's lock file could not be opened, as a
// file whose mode forbids it or a directory left in its place cannot be. This
// is what --force repairs.
var errLockUnusable = errors.New("the lock file cannot be used")

// exclusiveLock acquires an exclusive lock on the vault.
// It returns an unlock function and any error encountered.
func (v Vault) exclusiveLock() (func(), error) {
	if v == "" {
		return nil, errors.New("cannot lock a vault with no name")
	}
	f := flock.New(v.lockPath())
	locked, err := f.TryLock()
	if err != nil {
		return nil, fmt.Errorf("%w for vault %s: %w", errLockUnusable, v, err)
	}
	if !locked {
		return nil, fmt.Errorf("vault %s is currently %w", v, errLockHeld)
	}
	return func() { _ = f.Unlock() }, nil
}

// ExclusiveLockRepair is the one entry point for taking a vault's lock: it is
// exclusiveLock, and when repair is true it first makes a lock file that
// cannot be used usable again.
//
// Repairing is not taking. A lock another process holds is refused whether or
// not repair was asked for, because the only way past a held lock is to remove
// the lock file, which leaves the two processes holding two different files and
// each believing the vault is theirs. That is true of the lock on a vault and
// of the lock a name is claimed under alike, so neither is ever taken from
// anyone: what a caller can ask for is that an unusable lock file be made
// usable, after which the lock decides as it always does.
//
// Repairing therefore keeps the lock file's identity wherever there is one to
// keep, so that a process already holding it goes on holding it.
func (v Vault) ExclusiveLockRepair(repair bool) (func(), error) {
	unlock, err := v.exclusiveLock()
	if err == nil {
		return unlock, nil
	}
	if !repair {
		// The remedy is named here rather than in exclusiveLock, which is
		// called again after a repair: a second failure must not tell a user
		// who already typed --force to use it.
		if errors.Is(err, errLockUnusable) {
			// Repairing makes a lock file that exists usable. One that does
			// not exist could not be created, which is its directory's
			// permissions, and nothing --force does reaches those.
			if _, statErr := os.Lstat(v.lockPath()); errors.Is(statErr, os.ErrNotExist) {
				return nil, fmt.Errorf("%w. The directory it belongs in, %s, cannot be written to",
					err, filepath.Dir(v.lockPath()))
			}
			return nil, fmt.Errorf("%w. Use --force to repair it", err)
		}
		return nil, err
	}
	if errors.Is(err, errLockHeld) {
		// Say why the flag did not help, rather than repeat a refusal that
		// looks the same as the one given without it.
		return nil, fmt.Errorf(
			"%w. --force repairs a lock file that cannot be used, and does not take a lock another process holds", err)
	}
	if !errors.Is(err, errLockUnusable) {
		return nil, err
	}
	if repairErr := v.repairLock(); repairErr != nil {
		return nil, repairErr
	}
	return v.exclusiveLock()
}

// repairLock makes an unusable lock file usable, without changing what holds
// it. A file is chmod'd rather than removed, so that its identity survives and
// a lock another process took on it survives with it. Two things are removed
// instead, because neither can be opened and so neither can be held by anyone:
// a directory in the lock's place, and a symlink that does not resolve. A
// platform that locks a directory instead - Darwin does - has already excluded
// everyone else and never gets here.
func (v Vault) repairLock() error {
	p := v.lockPath()
	fi, err := os.Lstat(p)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			// Nothing to repair. The lock file is created by taking the lock.
			return nil
		}
		return fmt.Errorf("could not repair the lock on vault %s: %w", v, err)
	}
	if fi.IsDir() {
		if err := os.Remove(p); err != nil {
			return fmt.Errorf("could not remove the directory in place of the lock on vault %s: %w", v, err)
		}
		return nil
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		// Any symlink that does not resolve: one whose target is not there, one
		// that points into a directory nothing may enter, and one that loops.
		// A chmod would follow the link and fail on the target exactly as the
		// lock did, so the link is removed and the lock file created afresh.
		// One that does resolve is left to the chmod below, which reaches the
		// target the lock is taken on.
		if _, statErr := os.Stat(p); statErr != nil {
			if err := os.Remove(p); err != nil {
				return fmt.Errorf(
					"could not remove the broken symlink in place of the lock on vault %s: %w", v, err)
			}
			return nil
		}
	}
	if err := os.Chmod(p, 0600); err != nil {
		return fmt.Errorf("could not repair the lock on vault %s: %w", v, err)
	}
	return nil
}

// lockSuffix ends the name of the lock file, the one file mrs keeps beside a
// vault. findVaults skips it by this constant, so renaming the constant cannot
// silently turn lock files into stray entries the listing warns about.
const lockSuffix = ".lock"

// lockPath returns the path of the vault's lock file, beside the file a save
// replaces: a vault that is a symlink is locked beside its target, so that a
// vault reached through the link and through --file shares one lock. One whose
// target does not resolve is locked beside the link.
func (v Vault) lockPath() string {
	r := v.resolved()
	return filepath.Join(filepath.Dir(r.Path()), r.Name()+lockSuffix)
}
