package prompt

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// capturePrompt redirects prompts to a buffer for the duration of a test and
// returns it.
func capturePrompt(t *testing.T) *bytes.Buffer {
	t.Helper()
	var buf bytes.Buffer
	prev := promptOut
	promptOut = &buf
	t.Cleanup(func() { promptOut = prev })
	return &buf
}

// pretendTerminal makes the password prompt take stdin for a terminal, so that it
// writes the prompt. Reading the password afterwards still fails.
func pretendTerminal(t *testing.T) {
	t.Helper()
	prev := isTerminal
	isTerminal = func(int) bool { return true }
	t.Cleanup(func() { isTerminal = prev })
}

// withStdin replaces os.Stdin with a file holding the given input.
func withStdin(t *testing.T, input string) {
	t.Helper()
	f, err := os.CreateTemp(t.TempDir(), "stdin")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteString(input); err != nil {
		t.Fatal(err)
	}
	if _, err := f.Seek(0, 0); err != nil {
		t.Fatal(err)
	}
	prev := os.Stdin
	os.Stdin = f
	t.Cleanup(func() { os.Stdin = prev; _ = f.Close() })
}

func TestPasswordNeedsATerminal(t *testing.T) {
	capturePrompt(t)
	withStdin(t, "")

	_, err := askPassword("Password for vault personal")

	if !errors.Is(err, errNoTerminal) {
		t.Fatalf("expected errNoTerminal, got %v", err)
	}
	// One command may ask for both a current password and a new one.
	if !strings.Contains(err.Error(), "Password for vault personal") {
		t.Errorf("expected the error to name the prompt, got %q", err)
	}
}

// `echo a password > pw` leaves a newline that is not part of the password. A
// space is.
func TestOnlyATrailingNewlineIsTrimmedFromAPasswordFile(t *testing.T) {
	tests := map[string]struct{ contents, want string }{
		"bare":                {"a password", "a password"},
		"unix newline":        {"a password\n", "a password"},
		"windows newline":     {"a password\r\n", "a password"},
		"several":             {"a password\n\n", "a password"},
		"surrounding spaces":  {"  a password  \n", "  a password  "},
		"an interior newline": {"two\nlines\n", "two\nlines"},
	}
	for desc, tt := range tests {
		t.Run(desc, func(t *testing.T) {
			p := filepath.Join(t.TempDir(), "pw")
			if err := os.WriteFile(p, []byte(tt.contents), 0600); err != nil {
				t.Fatal(err)
			}
			got, err := readPasswordFile(p)
			if err != nil {
				t.Fatalf("readPasswordFile() error: %s", err)
			}
			if string(got) != tt.want {
				t.Errorf("expected %q, got %q", tt.want, got)
			}
		})
	}
}

func TestAMissingPasswordFileIsNamed(t *testing.T) {
	p := filepath.Join(t.TempDir(), "absent")
	_, err := readPasswordFile(p)
	if err == nil {
		t.Fatal("expected an error for a missing password file")
	}
	// In mrs's own wording, because the error the filesystem returns names the
	// path too.
	want := fmt.Sprintf("password file %q", p)
	if !strings.Contains(err.Error(), want) {
		t.Errorf("expected the error to contain %s, got %q", want, err)
	}
}

// A device or FIFO that never ends would otherwise be read until memory runs out.
func TestAPasswordFileLongerThanTheBoundIsRefused(t *testing.T) {
	exact := filepath.Join(t.TempDir(), "exact")
	if err := os.WriteFile(exact, bytes.Repeat([]byte("a"), maxPasswordFileLen), 0600); err != nil {
		t.Fatal(err)
	}
	if got, err := readPasswordFile(exact); err != nil || len(got) != maxPasswordFileLen {
		t.Fatalf("readPasswordFile() of %d bytes = %d bytes, %v", maxPasswordFileLen, len(got), err)
	}

	for _, p := range []string{"/dev/zero", filepath.Join(t.TempDir(), "long")} {
		if p != "/dev/zero" {
			if err := os.WriteFile(p, bytes.Repeat([]byte("a"), maxPasswordFileLen+1), 0600); err != nil {
				t.Fatal(err)
			}
		}
		_, err := readPasswordFile(p)
		if err == nil || !strings.Contains(err.Error(), "holds more than") {
			t.Errorf("readPasswordFile(%q) error = %v, want a refusal", p, err)
		}
	}
}

// acceptAny stands in for the caller's validator where a test is not about
// what a password has to be.
func acceptAny([]byte) error { return nil }

func TestAPasswordFileSkipsThePromptEntirely(t *testing.T) {
	buf := capturePrompt(t)
	p := filepath.Join(t.TempDir(), "pw")
	if err := os.WriteFile(p, []byte("a password"), 0600); err != nil {
		t.Fatal(err)
	}

	for _, get := range []func(string) ([]byte, error){
		func(f string) ([]byte, error) { return GivenOrPromptPassword("work", f) },
		func(f string) ([]byte, error) { return GivenOrPromptConfirmedPassword(acceptAny, "work", f) },
		func(f string) ([]byte, error) { return GivenOrPromptNewPassword(acceptAny, f) },
	} {
		got, err := get(p)
		if err != nil {
			t.Fatalf("error: %s", err)
		}
		if string(got) != "a password" {
			t.Errorf("expected the file's password, got %q", got)
		}
	}
	if buf.Len() != 0 {
		t.Errorf("expected no prompt when a password file is given, got %q", buf.String())
	}
}

// noTerminalToPromptOn points the prompt at a terminal that cannot be opened, as
// for a process that has a terminal on stdin but no controlling terminal.
func noTerminalToPromptOn(t *testing.T) {
	t.Helper()
	prev := ttyPath
	ttyPath = filepath.Join(t.TempDir(), "no-such-terminal")
	t.Cleanup(func() { ttyPath = prev })
}

func TestAPromptWithNoTerminalToWriteOnIsReported(t *testing.T) {
	noTerminalToPromptOn(t)
	pretendTerminal(t)
	withStdin(t, "a password\n")

	if _, err := GivenOrPromptPassword("work", ""); err == nil {
		t.Fatal("expected an error with no terminal to prompt on")
	} else if !errors.Is(err, errNoPrompt) {
		t.Errorf("expected errNoPrompt, got %q", err)
	} else if !strings.Contains(err.Error(), "--password-file") {
		t.Errorf("expected the error to name --password-file, got %q", err)
	}

	if _, err := Confirm(false, "Delete vault work?"); err == nil {
		t.Fatal("expected an error with no terminal to prompt on")
	} else if !strings.Contains(err.Error(), "--yes") {
		t.Errorf("expected the error to name --yes, got %q", err)
	}
}

func TestAPasswordFileIsCheckedWhenItIsRead(t *testing.T) {
	capturePrompt(t)
	p := filepath.Join(t.TempDir(), "pw")
	if err := os.WriteFile(p, []byte("short"), 0600); err != nil {
		t.Fatal(err)
	}
	refuse := func([]byte) error { return errors.New("password is no good") }

	if _, err := GivenOrPromptNewPassword(refuse, p); err == nil {
		t.Fatal("expected the password file to be refused")
	} else if !strings.Contains(err.Error(), "password is no good") {
		t.Errorf("expected the validator's error, got %q", err)
	}
}

func TestTheFlagThatSuppliesAPasswordIsNamed(t *testing.T) {
	capturePrompt(t)
	withStdin(t, "")

	// --password-file supplies a vault's current password, not a new one.
	tests := map[string]struct {
		get  func(string) ([]byte, error)
		flag string
	}{
		"current password": {
			func(f string) ([]byte, error) { return GivenOrPromptPassword("work", f) },
			"--password-file",
		},
		"a new vault": {
			func(f string) ([]byte, error) { return GivenOrPromptConfirmedPassword(acceptAny, "work", f) },
			"--password-file",
		},
		"changed password": {
			func(f string) ([]byte, error) { return GivenOrPromptNewPassword(acceptAny, f) },
			"--new-password-file",
		},
	}
	for desc, tt := range tests {
		t.Run(desc, func(t *testing.T) {
			_, err := tt.get("")
			if err == nil {
				t.Fatal("expected an error without a terminal")
			}
			if !strings.Contains(err.Error(), tt.flag) {
				t.Errorf("expected the error to name %s, got %q", tt.flag, err)
			}
		})
	}
}

func TestOnlyYesConfirms(t *testing.T) {
	tests := map[string]struct {
		input string
		want  bool
	}{
		"y":                {"y\n", true},
		"n":                {"n\n", false},
		"a bare newline":   {"\n", false},
		"end of input":     {"", false}, // which Ctrl-D gives
		"the whole word":   {"yes\n", true},
		"a capital Y":      {"Y\n", true},
		"y among spaces":   {" y \n", true}, // the answer is trimmed
		"something else":   {"maybe\n", false},
		"y then something": {"y and more\n", false},
	}
	for desc, tt := range tests {
		t.Run(desc, func(t *testing.T) {
			capturePrompt(t)
			pretendTerminal(t)
			withStdin(t, tt.input)
			got, err := Confirm(false, "Continue?")
			if err != nil {
				t.Fatalf("Confirm(%q) error: %s", tt.input, err)
			}
			if got != tt.want {
				t.Errorf("Confirm(%q) = %v, want %v", tt.input, got, tt.want)
			}
		})
	}
}

func TestAConfirmationNeedsATerminalOrAFlag(t *testing.T) {
	buf := capturePrompt(t)
	withStdin(t, "y\n")

	// Taking the safe answer would exit 0 having done nothing, which tells a
	// script that it was done.
	_, err := Confirm(false, "Delete vault personal?")
	if !errors.Is(err, errNoTerminal) {
		t.Fatalf("expected errNoTerminal, got %v", err)
	}
	if !strings.Contains(err.Error(), "--yes") {
		t.Errorf("expected the error to name --yes, got %q", err)
	}
	if buf.Len() != 0 {
		t.Errorf("expected no question to be asked, got %q", buf.String())
	}

	got, err := Confirm(true, "Delete vault personal?")
	if err != nil || !got {
		t.Fatalf("Confirm(true, ...) = %v, %v; want true, nil", got, err)
	}
	if buf.Len() != 0 {
		t.Errorf("expected no question to be asked, got %q", buf.String())
	}
}

func TestAnEmptyPasswordFileIsNamed(t *testing.T) {
	for _, contents := range []string{"", "\n", "\r\n"} {
		p := filepath.Join(t.TempDir(), "pw")
		if err := os.WriteFile(p, []byte(contents), 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := readPasswordFile(p); err == nil || !strings.Contains(err.Error(), p+`" is empty`) {
			t.Errorf("readPasswordFile() of %q error = %v, want it to name an empty file", contents, err)
		}
	}
}
