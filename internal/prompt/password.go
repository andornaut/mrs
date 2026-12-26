package prompt

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"

	"github.com/andornaut/mrs/internal/crypto"
)

// vaultPasswordPrompt names the vault, so that a user who named it by prefix,
// or not at all, sees which one was chosen before typing its password.
func vaultPasswordPrompt(vaultName string) string {
	return "Password for vault " + vaultName
}

// GivenOrPromptPassword returns the current password of the vault a report
// calls vaultName, from a file or from one prompt. The caller wipes it.
func GivenOrPromptPassword(vaultName, passwordFile string) ([]byte, error) {
	return givenOrPrompt(passwordFile, vaultPasswordPrompt(vaultName), "--password-file")
}

// givenOrPrompt reads the password from passwordFile when one was given, and
// otherwise prompts for it. An error for a missing terminal names flag.
func givenOrPrompt(passwordFile, msg, flag string) ([]byte, error) {
	if passwordFile != "" {
		return readPasswordFile(passwordFile)
	}
	p, err := askPassword(msg)
	if err != nil {
		return nil, withFlagHint(err, flag)
	}
	return p, nil
}

// GivenOrPromptConfirmedPassword returns the password for a new vault, from a
// file or from two prompts that must agree. validate refuses a password the
// caller will not accept. The caller wipes the returned slice.
func GivenOrPromptConfirmedPassword(validate func([]byte) error, vaultName, passwordFile string) ([]byte, error) {
	return givenOrPromptConfirmed(validate, passwordFile, vaultPasswordPrompt(vaultName), "--password-file")
}

// GivenOrPromptNewPassword is GivenOrPromptConfirmedPassword for the password a
// vault is being changed to.
func GivenOrPromptNewPassword(validate func([]byte) error, newPasswordFile string) ([]byte, error) {
	return givenOrPromptConfirmed(validate, newPasswordFile, "New password", "--new-password-file")
}

// givenOrPromptConfirmed calls validate before it asks for confirmation, so that
// nobody types a refused password twice. validate is a parameter so that this
// package does not depend on the vault package.
func givenOrPromptConfirmed(validate func([]byte) error, passwordFile, msg, flag string) ([]byte, error) {
	p, err := givenOrPrompt(passwordFile, msg, flag)
	if err != nil {
		return nil, err
	}
	if validateErr := validate(p); validateErr != nil {
		crypto.Wipe(p)
		return nil, validateErr
	}
	if passwordFile != "" {
		return p, nil
	}
	c, err := askPassword("Confirm password")
	if err != nil {
		crypto.Wipe(p)
		return nil, withFlagHint(err, flag)
	}
	defer crypto.Wipe(c)

	if !crypto.SecureCompare(p, c) {
		crypto.Wipe(p)
		return nil, errors.New("password mismatch")
	}
	return p, nil
}

// withFlagHint adds to an error for a missing terminal the flag that supplies
// the password instead.
func withFlagHint(err error, flag string) error {
	if errors.Is(err, errNoTerminal) || errors.Is(err, errNoPrompt) {
		return fmt.Errorf("%w. Use %s to supply the password", err, flag)
	}
	return err
}

// maxPasswordFileLen bounds the read of a device or FIFO that never ends.
const maxPasswordFileLen = 4096

// readPasswordFile reads a password into one buffer sized up front, because a
// growing read would leave copies that cannot be wiped. The caller wipes the
// returned slice.
func readPasswordFile(passwordFile string) ([]byte, error) {
	f, err := os.Open(passwordFile)
	if err != nil {
		return nil, fmt.Errorf("could not read from password file %q: %w", passwordFile, err)
	}
	defer func() { _ = f.Close() }()
	buf := make([]byte, maxPasswordFileLen+1)
	n, err := io.ReadFull(f, buf)
	if err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, io.ErrUnexpectedEOF) {
		crypto.Wipe(buf)
		return nil, fmt.Errorf("could not read from password file %q: %w", passwordFile, err)
	}
	if n > maxPasswordFileLen {
		crypto.Wipe(buf)
		return nil, fmt.Errorf("password file %q holds more than %d bytes", passwordFile, maxPasswordFileLen)
	}
	// Editors and `echo` append a newline that is not part of the password.
	p := bytes.TrimRight(buf[:n], "\r\n")
	// Otherwise reported as a wrong password, without naming the file.
	if len(p) == 0 {
		return nil, fmt.Errorf("password file %q is empty", passwordFile)
	}
	return p, nil
}
