package fs

import (
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"syscall"

	"github.com/andornaut/mrs/internal/config"
)

// tempDir is the per-run temporary directory, or empty if this run created none.
// It is remembered so that cleanup can remove it. A mutex rather than a
// sync.Once, because the signal handler reads it without creating a directory,
// possibly while the command is inside getTempDir.
var (
	tempDirMu sync.Mutex
	tempDir   string
)

// getTempDir returns the per-run temporary directory, creating it on the first
// call.
func getTempDir() (string, error) {
	tempDirMu.Lock()
	defer tempDirMu.Unlock()
	if tempDir != "" {
		return tempDir, nil
	}
	dir, err := makePrivateDir("")
	if err != nil {
		return "", err
	}
	tempDir = dir
	return tempDir, nil
}

// makePrivateDir creates a directory that only this user may enter, named by
// the os.MkdirTemp pattern, and returns its absolute path. The editor runs in
// another directory, from which a relative $MRS_TEMP would not resolve.
func makePrivateDir(pattern string) (string, error) {
	parent, err := filepath.Abs(config.TempParentDir())
	if err != nil {
		return "", err
	}
	if err := os.MkdirAll(parent, 0700); err != nil {
		return "", err
	}
	if err := ensurePrivateDir(parent); err != nil {
		return "", err
	}
	return os.MkdirTemp(parent, pattern)
}

// ensurePrivateDir refuses p unless it is a directory, not a symlink to one,
// owned by this user, and clears its group and other bits. MkdirAll accepts an
// existing directory whoever made it, and another user who owned p could
// replace the per-run directory holding plaintext with one of their own.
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
// string if it created none.
func createdTempDir() string {
	tempDirMu.Lock()
	defer tempDirMu.Unlock()
	return tempDir
}

// RemoveTempDir removes the per-run temporary directory, if this run created
// one.
func RemoveTempDir() error {
	p := createdTempDir()
	if p == "" {
		return nil
	}
	return os.RemoveAll(p)
}

// WriteKeptFile writes data to a file called name in a new directory beside the
// per-run ones, and returns its path. Cleanup leaves it in place, so data must
// be safe to leave on disk.
func WriteKeptFile(name string, data []byte) (string, error) {
	dir, err := makePrivateDir("unsaved-")
	if err != nil {
		return "", err
	}
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, data, 0600); err != nil {
		_ = os.RemoveAll(dir)
		return "", err
	}
	return p, nil
}

// WriteTempFile writes content to a new file in the per-run temporary directory
// and returns its path. The caller removes the file and wipes content.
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
