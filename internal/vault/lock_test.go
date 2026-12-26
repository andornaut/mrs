package vault

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// newTestVault returns a Vault rooted in a temp dir with name "test" and a salt.
func newTestVault(t *testing.T) Vault {
	t.Helper()
	return Vault(filepath.Join(t.TempDir(), "test."+testSalt))
}

func TestAnExclusiveLockExcludesASecondUntilItIsReleased(t *testing.T) {
	v := newTestVault(t)

	unlock, err := v.Lock()
	if err != nil {
		t.Fatalf("Lock() error: %v", err)
	}

	if _, statErr := os.Stat(v.lockPath()); statErr != nil {
		t.Errorf("expected lock file at %q: %v", v.lockPath(), statErr)
	}

	if _, lockErr := v.Lock(); lockErr == nil {
		t.Error("expected a second Lock() to fail while lock is held")
	}

	unlock()

	unlock2, err := v.Lock()
	if err != nil {
		t.Fatalf("Lock() after unlock error: %v", err)
	}
	unlock2()
}

// An unnamed vault has no lock path, so locking it would lock the vault
// directory itself.
func TestAnUnnamedVaultCannotBeLocked(t *testing.T) {
	if _, err := Vault("").Lock(); err == nil {
		t.Error("expected Lock() on an unnamed vault to return an error")
	}
}

// A lock another process holds is refused, whatever state its file is in: one
// that cannot be opened is repaired in place, so its holder goes on holding it.
func TestAHeldLockIsNeverTaken(t *testing.T) {
	for _, mode := range []os.FileMode{0600, 0} {
		t.Run(mode.String(), func(t *testing.T) {
			v := newTestVault(t)
			held, err := v.Lock()
			if err != nil {
				t.Fatalf("Lock() error: %v", err)
			}
			defer held()
			before, err := os.Stat(v.lockPath())
			if err != nil {
				t.Fatal(err)
			}
			if chmodErr := os.Chmod(v.lockPath(), mode); chmodErr != nil {
				t.Fatal(chmodErr)
			}

			unlock, err := v.Lock()
			if err == nil {
				unlock()
				t.Fatal("Lock() took a lock another process holds")
			}
			if !errors.Is(err, errLockHeld) {
				t.Errorf("Lock() = %v, want errLockHeld", err)
			}
			after, err := os.Stat(v.lockPath())
			if err != nil {
				t.Fatalf("expected the lock file to still be there: %v", err)
			}
			if !os.SameFile(before, after) {
				t.Error("expected the lock file to be kept, so that its holder goes on holding it")
			}
		})
	}
}

// Another process may have replaced a broken symlink with a lock file, and
// locked it, since this one saw the symlink. That file is not removed.
func TestRemovingABrokenSymlinkLeavesALockFileThatReplacedIt(t *testing.T) {
	v := newTestVault(t)
	held, err := v.Lock()
	if err != nil {
		t.Fatalf("Lock() error: %v", err)
	}
	defer held()

	if err := removeBrokenSymlink(v.lockPath()); err != nil {
		t.Fatalf("removeBrokenSymlink() error: %v", err)
	}
	if _, err := os.Stat(v.lockPath()); err != nil {
		t.Errorf("expected the lock file to be kept: %v", err)
	}
}

// A lock that is a symlink to a directory is refused. The chmod that repairs a
// file would follow the link and shut the directory.
func TestALockThatIsASymlinkToADirectoryIsRefused(t *testing.T) {
	v := newTestVault(t)
	target := t.TempDir()
	if err := os.Chmod(target, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, v.lockPath()); err != nil {
		t.Fatal(err)
	}

	// Called directly, because Darwin locks a directory and never repairs it.
	if err := v.repairLock(); err == nil || !strings.Contains(err.Error(), v.lockPath()) {
		t.Errorf("repairLock() = %v, want a refusal naming %s", err, v.lockPath())
	}
	fi, err := os.Stat(target)
	if err != nil {
		t.Fatal(err)
	}
	if got := fi.Mode().Perm(); got != 0700 {
		t.Errorf("the directory's mode became %v", got)
	}
}

func TestADirectoryThatIsNotEmptyIsKeptAndNamed(t *testing.T) {
	v := newTestVault(t)
	kept := filepath.Join(v.lockPath(), "kept")
	if err := os.MkdirAll(kept, 0700); err != nil {
		t.Fatal(err)
	}

	if err := v.repairLock(); err == nil || !strings.Contains(err.Error(), v.lockPath()) {
		t.Errorf("repairLock() = %v, want an error naming %s", err, v.lockPath())
	}
	if _, err := os.Stat(kept); err != nil {
		t.Errorf("expected the directory's contents to be kept: %v", err)
	}
}

// A lock file that cannot be created is a matter of its directory's
// permissions, so the directory is named.
func TestALockFileThatCannotBeCreatedNamesItsDirectory(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("running as root, which permission bits do not restrain")
	}
	dir := t.TempDir()
	v := Vault(filepath.Join(dir, "work."+testSalt))
	if err := os.Chmod(dir, 0500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(dir, 0700) })

	_, err := v.Lock()
	if err == nil || !strings.Contains(err.Error(), dir+", cannot be written to") {
		t.Errorf("Lock() error = %v, want it to name %s", err, dir)
	}
}
