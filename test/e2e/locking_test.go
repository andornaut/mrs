package e2e

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// heldVault starts an editing session that sits in the editor holding the
// vault's lock, and returns a function that ends it.
func (l *lab) heldVault(name, pwFile string) func() {
	l.t.Helper()
	ready := filepath.Join(filepath.Dir(l.Home), "lock-held-"+name)
	cmd := l.hangingEdit(ready, name, pwFile)

	// Only the held session needs these settings, not later commands.
	l.Setenv("FAKE_EDITOR_MODE", "noop")
	l.Unsetenv("FAKE_EDITOR_READY")

	return func() {
		_ = cmd.Process.Kill()
		_, _ = cmd.Process.Wait()
	}
}

// Nobody should type a password, or confirm a delete, for a vault another process
// is writing. stdin is a pipe, so asking first would fail with "stdin is not a
// terminal" instead.
func TestTheLockIsTakenBeforeAnythingIsAsked(t *testing.T) {
	l := newLab(t)
	pwFile := l.seedVault("work", "a password", "a key\na value\n")
	release := l.heldVault("work", pwFile)
	defer release()

	for _, args := range [][]string{
		{"add", "-v", "work"},
		{"edit", "-v", "work"},
		{"vault", "change-password", "work"},
		{"vault", "rm", "work"},
	} {
		l.RunStdin("a password\n", args...).
			AssertFailed().
			AssertStderr("locked by another process").
			AssertNoOutput("stdin is not a terminal")
	}
}

func TestReadersAreNotBlockedWhileAVaultIsOpen(t *testing.T) {
	l := newLab(t)
	pwFile := l.seedVault("work", "a password", "a key\nthe-secret-value\n")
	release := l.heldVault("work", pwFile)
	defer release()

	l.Run("export", "-v", "work", "-p", pwFile).
		AssertOK().
		AssertStdout("the-secret-value")

	l.Run("search", "-v", "work", "-p", pwFile, "a key").
		AssertOK().
		AssertStdout("the-secret-value")

	l.Run("vault", "ls").AssertOK().AssertStdoutEquals("work")
}

func TestAnotherVaultIsUnaffectedByAHeldLock(t *testing.T) {
	l := newLab(t)
	workPw := l.seedVault("work", "a password", "a key\na value\n")
	homePw := l.seedVault("home", "a password", "b key\nb value\n")
	release := l.heldVault("work", workPw)
	defer release()

	l.editorAppends("c key\nc value\n")
	l.Run("edit", "-v", "home", "-p", homePw).AssertOK()
	if got := l.export("home", homePw); !strings.Contains(got, "c value") {
		t.Fatalf("expected the edit to the other vault to be saved, got %q", got)
	}
}

// A lock file that cannot be opened is repaired in place, so the process that
// holds it goes on holding it.
func TestAHeldLockSurvivesItsFileBecomingUnusable(t *testing.T) {
	l := newLab(t)
	pwFile := l.seedVault("work", "a password", "a key\na value\n")
	release := l.heldVault("work", pwFile)
	defer release()

	l.editorAppends("late key\nlate value\n")
	for _, args := range [][]string{
		{"add", "-v", "work", "-p", pwFile},
		{"edit", "-v", "work", "-p", pwFile},
		{"vault", "change-password", "work", "-p", pwFile, "-n", pwFile},
		{"vault", "rm", "work", "--yes"},
		{"vault", "rename", "work", "elsewhere"},
	} {
		if err := os.Chmod(filepath.Join(l.VaultDir(), "work.lock"), 0); err != nil {
			t.Fatalf("failed to make the lock file unusable: %s", err)
		}
		l.Run(args...).
			AssertFailed().
			AssertStderr("vault work is locked by another process").
			AssertStderr("Wait for that process to finish, or stop it")
	}

	if got := l.export("work", pwFile); strings.Contains(got, "late value") {
		t.Fatalf("expected no write to have landed, got %q", got)
	}
}

// The repair is silent, because a lock file holds no data.
func TestAnUnusableLockFileIsRepaired(t *testing.T) {
	l := newLab(t)
	pwFile := l.seedVault("work", "a password", "a key\na value\n")
	lockPath := filepath.Join(l.VaultDir(), "work.lock")

	for _, tt := range []struct {
		name  string
		spoil func(*testing.T)
	}{
		{name: "a lock file nothing may open", spoil: func(t *testing.T) {
			t.Helper()
			if err := os.WriteFile(lockPath, nil, 0); err != nil {
				t.Fatalf("failed to write the lock file: %s", err)
			}
		}},
		{name: "a directory in its place", spoil: func(t *testing.T) {
			t.Helper()
			if err := os.Mkdir(lockPath, 0700); err != nil {
				t.Fatalf("failed to create the directory: %s", err)
			}
		}},
		// The target's directory must be missing too: otherwise taking the lock
		// creates the target through the link, and nothing needs repair.
		{name: "a symlink into a directory that is not there", spoil: func(t *testing.T) {
			t.Helper()
			if err := os.Symlink(filepath.Join(l.VaultDir(), "gone", "lock"), lockPath); err != nil {
				t.Fatalf("failed to create the symlink: %s", err)
			}
		}},
		{name: "a symlink that loops", spoil: func(t *testing.T) {
			t.Helper()
			if err := os.Symlink("work.lock", lockPath); err != nil {
				t.Fatalf("failed to create the symlink: %s", err)
			}
		}},
		{name: "a symlink into a directory nothing may enter", spoil: func(t *testing.T) {
			t.Helper()
			shut := filepath.Join(l.VaultDir(), "shut")
			if err := os.Mkdir(shut, 0700); err != nil {
				t.Fatalf("failed to create the directory: %s", err)
			}
			if err := os.WriteFile(filepath.Join(shut, "lock"), nil, 0600); err != nil {
				t.Fatalf("failed to write the target: %s", err)
			}
			if err := os.Chmod(shut, 0); err != nil {
				t.Fatalf("failed to shut the directory: %s", err)
			}
			t.Cleanup(func() { _ = os.Chmod(shut, 0700) })
			if err := os.Symlink(filepath.Join(shut, "lock"), lockPath); err != nil {
				t.Fatalf("failed to create the symlink: %s", err)
			}
		}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			_ = os.RemoveAll(lockPath)
			tt.spoil(t)

			l.editorAppends("")
			l.with(t).Run("edit", "-v", "work", "-p", pwFile).
				AssertOK().
				AssertNoOutput("lock")
		})
	}
}

func TestAReleasedLockDoesNotBlockLaterWrites(t *testing.T) {
	l := newLab(t)
	pwFile := l.seedVault("work", "a password", "a key\na value\n")

	release := l.heldVault("work", pwFile)
	release()

	// The killed holder left its lock file on disk.
	l.editorAppends("b key\nb value\n")
	l.Run("edit", "-v", "work", "-p", pwFile).AssertOK()
	if got := l.export("work", pwFile); !strings.Contains(got, "b value") {
		t.Fatalf("expected the later edit to be saved, got %q", got)
	}
}

// A symlinked vault is locked beside its target, so that a vault reached through
// the link and through --file has one lock.
func TestASymlinkedVaultSharesItsLockWithItsTarget(t *testing.T) {
	l := newLab(t)
	pwFile := l.seedVault("work", "a password", "a key\na value\n")
	p := outside(l, "work", "work")
	if err := os.Symlink(p, filepath.Join(l.VaultDir(), filepath.Base(p))); err != nil {
		t.Fatalf("failed to link the vault: %s", err)
	}

	release := l.heldVault("work", pwFile)
	defer release()

	l.Run("edit", "--file", p, "-p", pwFile).
		AssertFailed().
		AssertStderr("locked by another process")
}

// An interrupted save of a symlinked vault leaves its temporary file beside the
// target.
func TestRemovingOrRenamingASymlinkedVaultSweepsTheTargetsTemporaryFiles(t *testing.T) {
	for _, args := range [][]string{
		{"vault", "rm", "work", "--yes"},
		{"vault", "rename", "work", "renamed"},
	} {
		t.Run(args[1], func(t *testing.T) {
			l := newLab(t)
			l.seedVault("work", "a password", "a key\na value\n")
			p := outside(l, "work", "work")
			if err := os.Symlink(p, filepath.Join(l.VaultDir(), filepath.Base(p))); err != nil {
				t.Fatalf("failed to link the vault: %s", err)
			}
			stale := p + ".123456.tmp"
			if err := os.WriteFile(stale, []byte("stale"), 0600); err != nil {
				t.Fatalf("failed to write %s: %s", stale, err)
			}

			l.Run(args...).AssertOK()

			assertNotExists(t, stale)
			if _, err := os.Stat(p); err != nil {
				t.Errorf("expected the target to be left in place, stat err = %s", err)
			}
		})
	}
}
