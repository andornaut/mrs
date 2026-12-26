package vault

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"regexp"
	"strings"
	"unicode/utf8"
)

var (
	// A name cannot contain ".", which separates it from the salt, nor "/",
	// which would name a file in another directory.
	nameRegex = regexp.MustCompile(`^[\w-]+$`)
	// The exact shape crypto.Salt writes, so that a stray file in the vault
	// directory, such as notes.txt, is not taken for a vault.
	saltRegex = regexp.MustCompile(`^[A-Za-z0-9_-]{32}$`)
)

// maxNameLen keeps the longest filename made from a name, an atomic write's
// <name>.<salt>.<random>.tmp, within the 255 bytes most filesystems allow.
const maxNameLen = 200

// minPasswordLen is counted in characters, not bytes.
const minPasswordLen = 8

func validateName(n string) error {
	if !nameRegex.MatchString(n) {
		return fmt.Errorf("invalid vault name %q: use only ASCII letters, digits, \"_\" and \"-\"", n)
	}
	if len(n) > maxNameLen {
		return fmt.Errorf("vault name must be at most %d characters, but is %d characters", maxNameLen, len(n))
	}
	return nil
}

func validateSalt(s string) error {
	if !saltRegex.MatchString(s) {
		return fmt.Errorf("invalid vault salt %q", s)
	}
	return nil
}

// validateFilename checks the shape of a vault's filename, <name>.<salt>.
func validateFilename(n string) error {
	name, salt, hasSalt := strings.Cut(n, ".")
	if err := validateName(name); err != nil {
		return err
	}
	if !hasSalt {
		return fmt.Errorf("vault filename %q has no salt", n)
	}
	return validateSalt(salt)
}

// ValidateNewPassword is ValidatePassword for a password change, which asks for
// two passwords, so the error says which one was refused.
func ValidateNewPassword(p []byte) error {
	if err := ValidatePassword(p); err != nil {
		return fmt.Errorf("invalid new password: %w", err)
	}
	return nil
}

// ValidatePassword reports whether a password can be used for a vault.
func ValidatePassword(p []byte) error {
	// Trailing newlines are trimmed when a password file is read, so one that
	// remains means a file of several lines, which is probably not a password.
	if bytes.ContainsRune(p, '\n') {
		return errors.New("password cannot contain a newline")
	}
	if utf8.RuneCount(p) < minPasswordLen {
		return fmt.Errorf("password must contain at least %d characters", minPasswordLen)
	}
	return nil
}

// validatePath reports whether p, whose filename the caller has validated,
// exists and is not a directory. Callers report its errors after "cannot be
// read:".
func validatePath(p string) error {
	fi, err := os.Stat(p)
	if err != nil {
		// Callers take os.ErrNotExist to mean there is no vault, but a symlink
		// to a drive that is not mounted is one.
		if errors.Is(err, os.ErrNotExist) {
			if _, lstatErr := os.Lstat(p); lstatErr == nil {
				return errors.New("a symlink whose target is not there")
			}
		}
		return err
	}
	if fi.IsDir() {
		return errors.New("a vault is a file, and this is a directory")
	}
	return nil
}
