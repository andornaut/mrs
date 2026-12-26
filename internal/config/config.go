package config

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"unicode"
)

// DefaultVaultName returns the value of $MRS_DEFAULT_VAULT_NAME.
func DefaultVaultName() string {
	return os.Getenv("MRS_DEFAULT_VAULT_NAME")
}

var fallbackEditors = []string{"vim", "vi", "nano"}

// lookPath is a test seam.
var lookPath = exec.LookPath

// Editor returns the text editor to run, as a program followed by its
// arguments: $VISUAL, else $EDITOR, the order git and crontab use, else the
// first of fallbackEditors that is on PATH.
//
// A variable is split on whitespace, honouring quotes and backslash escapes, so
// that it can carry arguments and a path that contains a space. No shell runs
// it, so nothing else is interpreted.
func Editor() []string {
	for _, name := range []string{"VISUAL", "EDITOR"} {
		if argv := splitArgs(os.Getenv(name)); len(argv) > 0 {
			return argv
		}
	}
	for _, name := range fallbackEditors {
		if _, err := lookPath(name); err == nil {
			return fallbackArgv(name)
		}
	}
	// Not on PATH, so running it fails with an error that names an editor.
	return fallbackArgv(fallbackEditors[0])
}

// fallbackArgv returns the command for a fallback editor. Vim is told to keep no
// swap file (-n), viminfo (-i NONE), backup or undo file, each of which could
// store secrets outside the file mrs removes. -c runs after the vimrc, which may
// turn the last two on. vi may be an implementation that rejects these options.
func fallbackArgv(name string) []string {
	if name == "vim" {
		return []string{name, "-n", "-i", "NONE", "-c", "set nobackup nowritebackup noundofile"}
	}
	return []string{name}
}

func splitArgs(s string) []string {
	var (
		argv    []string
		current strings.Builder
		quote   rune
		escaped bool
		started bool
	)
	for _, r := range s {
		switch {
		case escaped:
			current.WriteRune(r)
			escaped = false
		case r == '\\' && quote != '\'':
			// A backslash is literal inside single quotes.
			escaped = true
			started = true
		case quote != 0:
			if r == quote {
				quote = 0
			} else {
				current.WriteRune(r)
			}
		case r == '\'' || r == '"':
			quote = r
			started = true
		case unicode.IsSpace(r):
			if started {
				argv = append(argv, current.String())
				current.Reset()
				started = false
			}
		default:
			current.WriteRune(r)
			started = true
		}
	}
	if started {
		argv = append(argv, current.String())
	}
	return argv
}

func baseDir() (string, error) {
	if b := os.Getenv("MRS_HOME"); b != "" {
		// A relative path, such as an unexpanded ~, would make the vaults found
		// depend on the working directory.
		if !filepath.IsAbs(b) {
			return "", fmt.Errorf("$MRS_HOME must be an absolute path, but is %q", b)
		}
		return b, nil
	}
	// The XDG Base Directory specification says to ignore a relative path.
	if dataDir := os.Getenv("XDG_DATA_HOME"); filepath.IsAbs(dataDir) {
		return filepath.Join(dataDir, "mrs"), nil
	}
	homeDir, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(homeDir, ".local/share/mrs"), nil
}

// VaultDir returns the directory where mrs stores vault files, without
// creating it.
func VaultDir() (string, error) {
	base, err := baseDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(base, "vaults"), nil
}

// GetVaultDir returns the directory where mrs stores vault files, creating it
// if it does not exist.
func GetVaultDir() (string, error) {
	p, err := VaultDir()
	if err != nil {
		return "", err
	}
	if err := os.MkdirAll(p, 0700); err != nil {
		return "", err
	}
	// MkdirAll leaves an existing directory's mode alone, so clear its group
	// and other bits. Setting 0700 outright would make a directory the user
	// made read-only writable. Best-effort, because a directory whose mode
	// cannot be changed is still usable.
	if fi, statErr := os.Stat(p); statErr == nil {
		_ = os.Chmod(p, fi.Mode().Perm()&^0077)
	}
	return p, nil
}

// TempParentDir returns the directory that holds each run's temporary
// directory, without creating it: a directory in $MRS_TEMP, else in
// $XDG_RUNTIME_DIR, else in the system temporary directory.
func TempParentDir() string {
	p := os.Getenv("MRS_TEMP")
	if p == "" {
		p = os.Getenv("XDG_RUNTIME_DIR")
	}
	parent := "mrs"
	if p == "" {
		p = os.TempDir()
		// Shared by every user, so the parent's name must not clash with
		// another user's.
		parent = fmt.Sprintf("mrs-%d", os.Geteuid())
	}
	return filepath.Join(p, parent)
}
