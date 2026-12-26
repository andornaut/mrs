package vault

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"

	"github.com/gofrs/flock"
)

// errLockHeld is the one failure to lock that Lock does not try to repair.
var errLockHeld = errors.New("locked by another process")

// Lock takes the vault's exclusive lock without waiting for it, and returns
// the function that releases it. A lock another process holds is refused.
//
// A lock file that cannot be opened is repaired first, never removed: a process
// may hold it, and removing it would let a second process lock a new file while
// the first still writes.
func (v Vault) Lock() (func(), error) {
	if v == "" {
		return nil, errors.New("cannot lock a vault with no name")
	}
	unlock, err := v.tryLock()
	if err == nil || errors.Is(err, errLockHeld) {
		return unlock, err
	}
	if repairErr := v.repairLock(); repairErr != nil {
		return nil, fmt.Errorf("could not repair the lock file of vault %s: %w", v, repairErr)
	}
	unlock, err = v.tryLock()
	if err != nil && !errors.Is(err, errLockHeld) {
		// Still missing, so it could not be created in its directory.
		if _, statErr := os.Lstat(v.lockPath()); errors.Is(statErr, os.ErrNotExist) {
			return nil, fmt.Errorf("%w. The directory it belongs in, %s, cannot be written to",
				err, filepath.Dir(v.lockPath()))
		}
	}
	return unlock, err
}

// tryLock takes the lock as it stands, without repairing its file.
func (v Vault) tryLock() (func(), error) {
	f := flock.New(v.lockPath())
	locked, err := f.TryLock()
	if err != nil {
		return nil, fmt.Errorf("the lock file of vault %s cannot be used: %w", v, err)
	}
	if !locked {
		return nil, fmt.Errorf("vault %s is %w. Wait for that process to finish, or stop it, then try again",
			v, errLockHeld)
	}
	return func() { _ = f.Unlock() }, nil
}

// repairLock makes a lock file that cannot be opened usable, and does nothing
// when there is none. A file is chmod'd, so that a lock held on it survives. An
// empty directory and a symlink that does not resolve are removed: neither can
// be opened, so neither can be held. Darwin can lock a directory, so there one
// in the lock's place never gets here.
//
// Two processes may repair one lock at once, so neither removal may reach a
// lock file that the other has just created.
func (v Vault) repairLock() error {
	p := v.lockPath()
	fi, err := os.Lstat(p)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if fi.IsDir() {
		// Not os.Remove, which would also remove a lock file.
		err = syscall.Rmdir(p)
		if err == nil || errors.Is(err, syscall.ENOENT) || errors.Is(err, syscall.ENOTDIR) {
			return nil
		}
		return &os.PathError{Op: "rmdir", Path: p, Err: err}
	}
	if isBrokenSymlink(p) {
		return removeBrokenSymlink(p)
	}
	// Follows a symlink that resolves, to the target the lock is taken on.
	target, err := os.Stat(p)
	if err != nil {
		return err
	}
	// A chmod to 0600 would make a directory the symlink points to unusable.
	if !target.Mode().IsRegular() {
		return fmt.Errorf("%s is not a file", p)
	}
	return os.Chmod(p, 0600)
}

// isBrokenSymlink reports whether p is a symlink that does not resolve: its
// target is missing or cannot be reached, or it loops.
func isBrokenSymlink(p string) bool {
	fi, err := os.Lstat(p)
	if err != nil || fi.Mode()&os.ModeSymlink == 0 {
		return false
	}
	_, err = os.Stat(p)
	return err != nil
}

// removeBrokenSymlink removes p if it is still a broken symlink. No system call
// removes only a symlink, so the check and the removal are made under a lock on
// the directory: without it, another process could replace the symlink with a
// lock file between the two, and that file would be removed.
func removeBrokenSymlink(p string) error {
	dir := flock.New(filepath.Dir(p), flock.SetFlag(os.O_RDONLY))
	if err := dir.Lock(); err != nil {
		return fmt.Errorf("could not remove the broken symlink %s: %w", p, err)
	}
	defer func() { _ = dir.Unlock() }()
	if !isBrokenSymlink(p) {
		return nil
	}
	return os.Remove(p)
}

const lockSuffix = ".lock"

// lockPath returns the path of the vault's lock file. A symlinked vault is
// locked beside its target, so that the link and --file share one lock, or
// beside the link when it does not resolve.
func (v Vault) lockPath() string {
	r := v.resolved()
	return filepath.Join(filepath.Dir(r.Path()), r.Name()+lockSuffix)
}
