package fs

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// ErrDirSync reports that WriteFileAtomic replaced the file but could not sync
// its directory, so the rename may not survive a power loss. Callers may treat
// it as a warning.
var ErrDirSync = errors.New("the parent directory could not be synced")

// TempSuffix ends the name of every temporary file WriteFileAtomic creates.
const TempSuffix = ".tmp"

// RemoveTempFiles removes the temporary files that interrupted atomic writes of
// the file at p left behind.
//
// filepath.Glob is not used: it would interpret metacharacters in the
// directory's own path, and it reports an unreadable directory as no matches.
func RemoveTempFiles(p string) error {
	dir := filepath.Dir(p)
	entries, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	prefix := filepath.Base(p) + "."
	var errs []error
	for _, e := range entries {
		name := e.Name()
		if !isTempName(prefix, name) {
			continue
		}
		if err := os.Remove(filepath.Join(dir, name)); err != nil && !errors.Is(err, os.ErrNotExist) {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// isTempName reports whether name is one os.CreateTemp gives the pattern
// prefix+"*"+TempSuffix, whose random part is decimal digits. Any other name is
// a file of the user's, which the sweep must not remove.
func isTempName(prefix, name string) bool {
	middle, ok := strings.CutPrefix(name, prefix)
	if !ok {
		return false
	}
	middle, ok = strings.CutSuffix(middle, TempSuffix)
	if !ok || middle == "" {
		return false
	}
	for _, r := range middle {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

// WriteFileAtomic writes data to a temporary file beside p and renames it into
// place, so that a crash or full disk cannot leave a truncated file. If p is a
// symlink, its target is replaced. An existing file keeps its owner permission
// bits and loses its group and other bits; a new file gets defaultPerm. If only
// syncing the directory fails, the returned error wraps ErrDirSync.
func WriteFileAtomic(p string, data []byte, defaultPerm os.FileMode) (err error) {
	// A symlink whose target is away is refused, because the rename would
	// replace the link and leave the target out of date.
	target, err := filepath.EvalSymlinks(p)
	if err == nil {
		p = target
	} else if fi, lstatErr := os.Lstat(p); lstatErr == nil && fi.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("the target of the symlink %s cannot be reached: %w", p, err)
	}
	perm := defaultPerm
	if fi, statErr := os.Stat(p); statErr == nil {
		// Keeps a stricter mode the user chose, but not one loosened by a
		// restored archive or an rsync.
		perm = fi.Mode().Perm() &^ 0077
	}

	f, err := os.CreateTemp(filepath.Dir(p), filepath.Base(p)+".*"+TempSuffix)
	if err != nil {
		return err
	}
	tempPath := f.Name()
	renamed := false
	defer func() {
		if !renamed {
			_ = f.Close()
			_ = os.Remove(tempPath)
		}
	}()

	if err = f.Chmod(perm); err != nil {
		return err
	}
	if _, err = f.Write(data); err != nil {
		return err
	}
	if err = f.Sync(); err != nil {
		return err
	}
	if err = f.Close(); err != nil {
		return err
	}
	if err = os.Rename(tempPath, p); err != nil {
		return err
	}
	renamed = true
	if syncErr := syncDir(filepath.Dir(p)); syncErr != nil {
		return fmt.Errorf("%w: %w", ErrDirSync, syncErr)
	}
	return nil
}

func syncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer func() { _ = d.Close() }()
	return d.Sync()
}
