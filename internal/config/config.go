package config

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"unicode"
)

// DefaultVaultName returns the vault named by $MRS_DEFAULT_VAULT_NAME, or the
// empty string. It is read on each call rather than at startup, as every other
// setting here is, so that the environment mrs runs in is the one it reads.
func DefaultVaultName() string {
	return os.Getenv("MRS_DEFAULT_VAULT_NAME")
}

// fallbackEditors are the editors to fall back on when neither $VISUAL nor
// $EDITOR names one, in the order they are tried. The first that is on PATH is
// the one that runs.
var fallbackEditors = []string{"vim", "vi", "nano"}

// lookPath is the test seam for finding a fallback editor on PATH.
var lookPath = exec.LookPath

// Editor returns the command to run to launch a text editor, as a program
// followed by its arguments: $VISUAL, else $EDITOR, else the first of
// fallbackEditors that is on PATH. $VISUAL is read first because that is the
// order git, crontab and sudoedit read them in, and an editor chosen for one of
// those is the editor a user expects here.
//
// Either variable commonly carries arguments - "vim -n", "code -w",
// "emacsclient -t" - so it is split rather than treated as a single program
// name. Arguments are split on whitespace, honouring single quotes, double
// quotes and backslash escapes, so that a program whose path contains a space
// can be quoted. The editor is executed directly rather than through a shell,
// so no shell metacharacters are interpreted.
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
	// Nothing on PATH: name the first fallback anyway, so that the failure the
	// user is shown is an editor that could not be run rather than an empty
	// command.
	return fallbackArgv(fallbackEditors[0])
}

// fallbackArgv returns the command for a fallback editor. Vim is told to keep
// no swap file (-n) and no viminfo (-i NONE), which would otherwise store the
// registers a secret was yanked or deleted into, and the searches typed, in
// the user's home directory after mrs has removed the file. Only vim is given
// them: vi may be an implementation that rejects them, and an editor the user
// named is run as they named it.
func fallbackArgv(name string) []string {
	if name == "vim" {
		return []string{name, "-n", "-i", "NONE"}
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

// baseDir returns the directory where mrs stores its files
func baseDir() (string, error) {
	if b := os.Getenv("MRS_HOME"); b != "" {
		// A relative path, including one that begins with a ~ the shell did
		// not expand, would name a different directory from each working
		// directory, so the vaults found would depend on where mrs was run.
		if !filepath.IsAbs(b) {
			return "", fmt.Errorf("$MRS_HOME must be an absolute path, but is %q", b)
		}
		return b, nil
	}
	// The XDG Base Directory specification makes a relative path here invalid,
	// to be ignored.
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
// creating it. For a caller that only asks where the directory is, such as one
// deciding how to name a vault in a report, creating it would be a side effect.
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
	// MkdirAll leaves a directory that already exists alone, so a vault
	// directory readable by others - restored from an archive, or made under a
	// permissive umask - has its group and other bits cleared. Only those:
	// setting the mode outright would add write permission to a directory
	// deliberately made read-only. This is best-effort, since a directory mrs
	// may not chmod, or one on a filesystem that has no modes to set, is still
	// usable for storing vaults.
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
		// The system temporary directory is shared by every user, so the
		// parent is named for this one: another user's must not stand in the
		// way of this user's.
		parent = fmt.Sprintf("mrs-%d", os.Geteuid())
	}
	return filepath.Join(p, parent)
}
