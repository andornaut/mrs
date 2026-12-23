package prompt

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"

	"github.com/andornaut/mrs/internal/crypto"
)

// GivenOrPromptPassword returns a vault's current password, from a file or
// from one prompt. The caller is responsible for wiping the returned slice.
func GivenOrPromptPassword(passwordFile string) ([]byte, error) {
	return givenOrPrompt(passwordFile, "Vault password", "--password-file")
}

// givenOrPrompt reads the password from passwordFile when one was given, and
// otherwise prompts for it, naming flag where there is no terminal to ask on.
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

// GivenOrPromptConfirmedPassword returns the password for a vault being
// created, from a file or from two prompts that must agree. validate refuses a
// password the caller will not accept.
func GivenOrPromptConfirmedPassword(validate func([]byte) error, passwordFile string) ([]byte, error) {
	return givenOrPromptConfirmed(validate, passwordFile, "Vault password", "--password-file")
}

// GivenOrPromptNewPassword returns the password a vault is being changed to,
// from a file or from two prompts that must agree. validate refuses a password
// the caller will not accept.
func GivenOrPromptNewPassword(validate func([]byte) error, newPasswordFile string) ([]byte, error) {
	return givenOrPromptConfirmed(validate, newPasswordFile, "New password", "--new-password-file")
}

// givenOrPromptConfirmed takes validate rather than calling into the vault
// package, which would make prompt depend on it to ask a question.
//
// A typed password is checked before it is asked for a second time: a password
// mrs will not accept is refused after one entry rather than after two. A
// password read from a file is checked as soon as it is read, before anything
// else is asked for. The caller checks again, which is the answer that counts.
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
		// A password from a file needs no confirmation: it was not typed.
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

// withFlagHint names the flag that supplies a password where mrs cannot ask for
// one, whether because stdin is not a terminal or because there is no terminal
// to ask on. The prompt itself cannot name it, because which flag applies
// depends on which password is being asked for: --password-file supplies a
// vault's current password and cannot supply the one it is being changed to.
func withFlagHint(err error, flag string) error {
	if errors.Is(err, errNoTerminal) || errors.Is(err, errNoPrompt) {
		return fmt.Errorf("%w. Use %s to supply the password", err, flag)
	}
	return err
}

// maxPasswordFileLen is the most a password file may hold. A password is a
// line, so this is generous; it bounds a device or FIFO that never ends, which
// would otherwise be read until memory runs out.
const maxPasswordFileLen = 4096

// readPasswordFile reads a password into one buffer sized up front, so that no
// growing read leaves an unwipeable copy of it behind. The caller is
// responsible for wiping the returned slice.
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
	// Trim trailing newlines, which editors and `echo` append, to match what
	// the interactive password prompt returns.
	return bytes.TrimRight(buf[:n], "\r\n"), nil
}
