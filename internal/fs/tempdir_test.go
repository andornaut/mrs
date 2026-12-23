package fs

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// resetTempDir forgets the temporary directory, so that the next call creates a
// new one.
func resetTempDir() {
	tempDirMu.Lock()
	defer tempDirMu.Unlock()
	tempDir = ""
	errTempDir = nil
	tempDirDone = false
}

func TestATemporaryFileIsWrittenReadableOnlyByItsOwner(t *testing.T) {
	// The temp dir is remembered for the process, so a previous test's must be
	// forgotten for this one's MRS_TEMP to be read.
	resetTempDir()
	t.Cleanup(resetTempDir)
	tmpRoot := t.TempDir()
	t.Setenv("MRS_TEMP", tmpRoot)

	content := "secret data"
	path, err := WriteTempFile([]byte(content))
	if err != nil {
		t.Fatalf("WriteTempFile() error = %v", err)
	}
	defer func() { _ = os.Remove(path) }()

	// Verify content
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != content {
		t.Errorf("WriteTempFile() content = %v, expected %v", string(got), content)
	}

	// Verify permissions
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0600 {
		t.Errorf("WriteTempFile() permissions = %v, expected 0600", info.Mode().Perm())
	}
}

// A run that decrypted nothing created no temporary directory, and its cleanup
// must not create one either: asking for the directory in order to remove it
// would make one on every such run, and would report a directory that could not
// be created as secrets left on disk.
func TestCleanupOfARunThatDecryptedNothingCreatesNoTempDir(t *testing.T) {
	resetTempDir()
	t.Cleanup(resetTempDir)
	tmpRoot := t.TempDir()
	t.Setenv("MRS_TEMP", tmpRoot)

	if err := RemoveTempDir(); err != nil {
		t.Fatalf("RemoveTempDir() error: %v", err)
	}

	entries, err := os.ReadDir(tmpRoot)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		t.Errorf("expected the cleanup to create nothing, found %v", entries)
	}
}

// The temporary directory is created once and remembered: a second caller gets
// the same directory, and cleanup reads what was created without creating one.
// A directory per call would be a directory the cleanup on exit never removes.
func TestTheTempDirIsCreatedOnceAndRememberedForCleanup(t *testing.T) {
	resetTempDir()
	t.Cleanup(resetTempDir)
	t.Setenv("MRS_TEMP", t.TempDir())

	if got := createdTempDir(); got != "" {
		t.Fatalf("createdTempDir() before any getTempDir() = %q, want \"\"", got)
	}
	first, err := getTempDir()
	if err != nil {
		t.Fatalf("getTempDir() error: %v", err)
	}
	second, err := getTempDir()
	if err != nil {
		t.Fatalf("getTempDir() error: %v", err)
	}
	if first != second {
		t.Errorf("getTempDir() = %q then %q, want the same directory", first, second)
	}
	if got := createdTempDir(); got != first {
		t.Errorf("createdTempDir() = %q, want the created directory %q", got, first)
	}
}

// A directory that could not be created stays that way for the run: a later
// caller gets the same failure even once the cause is gone, and cleanup has
// nothing to remove, so it must not report secrets left on disk.
func TestATempDirThatCouldNotBeCreatedIsRememberedAndLeavesNothingToRemove(t *testing.T) {
	resetTempDir()
	t.Cleanup(resetTempDir)
	base := t.TempDir()
	t.Setenv("MRS_TEMP", base)
	blocker := filepath.Join(base, "mrs")
	if err := os.WriteFile(blocker, nil, 0600); err != nil {
		t.Fatal(err)
	}

	_, first := getTempDir()
	if first == nil {
		t.Fatal("getTempDir() = <nil>, want a failure where a file is in the way")
	}
	if err := os.Remove(blocker); err != nil {
		t.Fatal(err)
	}
	if _, second := getTempDir(); !errors.Is(second, first) {
		t.Errorf("getTempDir() error = %v, want the first failure %v", second, first)
	}
	if err := RemoveTempDir(); err != nil {
		t.Errorf("RemoveTempDir() error = %v, want none", err)
	}
	if entries, err := os.ReadDir(base); err != nil || len(entries) != 0 {
		t.Errorf("expected nothing to be created, found %v (error %v)", entries, err)
	}
}

// The directory the per-run directories sit in must be this user's own: one
// that another user made first, or a symlink someone put in its place, would
// let them swap the directory holding plaintext for one of their own.
func TestTheTempDirParentMustBeAPrivateDirectory(t *testing.T) {
	t.Run("A parent open to others is narrowed", func(t *testing.T) {
		resetTempDir()
		t.Cleanup(resetTempDir)
		base := t.TempDir()
		t.Setenv("MRS_TEMP", base)
		parent := filepath.Join(base, "mrs")
		if err := os.Mkdir(parent, 0705); err != nil {
			t.Fatal(err)
		}
		// The umask may have narrowed the Mkdir. Open to others and not to the
		// group, so that clearing only the group's bits would leave it open.
		if err := os.Chmod(parent, 0705); err != nil {
			t.Fatal(err)
		}

		if _, err := getTempDir(); err != nil {
			t.Fatalf("getTempDir() error: %v", err)
		}
		fi, err := os.Stat(parent)
		if err != nil {
			t.Fatal(err)
		}
		if got := fi.Mode().Perm(); got != 0700 {
			t.Errorf("parent mode = %o, want 0700", got)
		}
	})

	t.Run("A symlink in the parent's place is refused", func(t *testing.T) {
		resetTempDir()
		t.Cleanup(resetTempDir)
		base := t.TempDir()
		t.Setenv("MRS_TEMP", base)
		elsewhere := t.TempDir()
		if err := os.Symlink(elsewhere, filepath.Join(base, "mrs")); err != nil {
			t.Fatal(err)
		}

		_, err := getTempDir()
		if err == nil || !strings.Contains(err.Error(), "not a directory owned by you") {
			t.Fatalf("getTempDir() error = %v, want a refusal of the symlink", err)
		}
		if entries, _ := os.ReadDir(elsewhere); len(entries) != 0 {
			t.Errorf("a run directory was made through the symlink: %v", entries)
		}
	})
}
