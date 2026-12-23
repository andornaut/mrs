package fs

import (
	"fmt"
	"os"
	"sync"
	"syscall"

	"github.com/andornaut/mrs/internal/config"
)

// The temporary directory has to be remembered: os.MkdirTemp creates a new
// directory on every call, so a second caller would otherwise get a directory
// that the cleanup on exit never removes.
//
// A mutex rather than a sync.Once, because createdTempDir has to read what was
// remembered without asking for a directory to be created. The signal handler
// reads it while the command may still be inside getTempDir.
var (
	tempDirMu   sync.Mutex
	tempDir     string
	errTempDir  error
	tempDirDone bool
)

// getTempDir returns the directory where mrs stores temporary files.
// It creates the directory if it does not exist.
func getTempDir() (string, error) {
	tempDirMu.Lock()
	defer tempDirMu.Unlock()
	if tempDirDone {
		return tempDir, errTempDir
	}
	tempDirDone = true

	p := config.TempParentDir()
	if err := os.MkdirAll(p, 0700); err != nil {
		errTempDir = err
		return "", errTempDir
	}
	if err := ensurePrivateDir(p); err != nil {
		errTempDir = err
		return "", errTempDir
	}
	p, err := os.MkdirTemp(p, "")
	if err != nil {
		errTempDir = err
		return "", errTempDir
	}
	tempDir = p
	return tempDir, nil
}

// ensurePrivateDir refuses p unless it is a directory, not a symlink to one,
// owned by this user, and narrows its mode to 0700. MkdirAll accepts a
// directory that already exists whoever made it, and a parent another user
// owns lets that user rename the per-run directory holding plaintext and put
// one of their own in its place.
func ensurePrivateDir(p string) error {
	fi, err := os.Lstat(p)
	if err != nil {
		return err
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !fi.IsDir() || !ok || int(st.Uid) != os.Geteuid() {
		return fmt.Errorf("temporary directory %s is not a directory owned by you; remove it or set $MRS_TEMP", p)
	}
	if fi.Mode().Perm()&0077 != 0 {
		if err := os.Chmod(p, fi.Mode().Perm()&^0077); err != nil {
			return err
		}
	}
	return nil
}

// createdTempDir returns the temporary directory this run created, or the empty
// string if it never created one. Cleanup asks for this rather than for
// getTempDir, which creates: a run that decrypts nothing would otherwise make a
// directory only to remove it, and a run whose directory could not be made
// would be reported as having left secrets behind.
func createdTempDir() string {
	tempDirMu.Lock()
	defer tempDirMu.Unlock()
	return tempDir
}

// resetTempDir forgets the temporary directory, so that the next call creates a
// new one. This is only used for testing.
func resetTempDir() {
	tempDirMu.Lock()
	defer tempDirMu.Unlock()
	tempDir = ""
	errTempDir = nil
	tempDirDone = false
}

// RemoveTempDir removes the temporary directory if it was created.
// This should be called via defer in main.go.
func RemoveTempDir() error {
	p := createdTempDir()
	if p == "" {
		// No directory was created, so nothing was written to one and there is
		// nothing to remove. Asking getTempDir instead would create a directory
		// on every run that never decrypted anything, and would report a
		// directory that could not be created as secrets left on disk.
		return nil
	}
	return os.RemoveAll(p)
}

// WriteTempFile writes the given content to a newly created temp file in the
// per-run temporary directory, which cleanup removes on exit. The caller is
// responsible for removing the created file and for wiping content.
func WriteTempFile(content []byte) (string, error) {
	dir, err := getTempDir()
	if err != nil {
		return "", err
	}
	f, err := os.CreateTemp(dir, "")
	if err != nil {
		return "", err
	}
	defer func() { _ = f.Close() }()
	if _, err := f.Write(content); err != nil {
		return "", err
	}
	return f.Name(), nil
}
