package e2e

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

// interruptedEdit starts an editing session, waits until the decrypted file is
// on disk, and returns its path along with the running command.
func (l *lab) interruptedEdit(name, pwFile string) (string, *exec.Cmd) {
	l.t.Helper()
	ready := filepath.Join(filepath.Dir(l.Home), "editor-ready")
	cmd := l.hangingEdit(ready, name, pwFile)
	editing := strings.TrimSpace(readFile(l.t, ready))

	if !strings.Contains(readFile(l.t, editing), "the-secret-value") {
		l.t.Fatalf("expected the decrypted file at %s to hold the secrets", editing)
	}
	return editing, cmd
}

func TestAnInterruptedEditingSessionLeavesNoPlaintext(t *testing.T) {
	// stdin is not a terminal here, so mrs does not leave SIGINT and SIGQUIT to
	// the editor.
	signals := []struct {
		name string
		sig  syscall.Signal
	}{
		{"SIGINT", syscall.SIGINT},
		{"SIGTERM", syscall.SIGTERM},
		{"SIGHUP", syscall.SIGHUP},
		{"SIGQUIT", syscall.SIGQUIT},
	}
	for _, s := range signals {
		t.Run(s.name, func(t *testing.T) {
			l := newLab(t)
			pwFile := l.seedVault("personal", "a password", "a key\nthe-secret-value\n")
			editing, cmd := l.interruptedEdit("personal", pwFile)

			if err := cmd.Process.Signal(s.sig); err != nil {
				t.Fatalf("failed to signal mrs: %s", err)
			}
			waitForExit(t, cmd)
			if got, want := cmd.ProcessState.ExitCode(), 128+int(s.sig); got != want {
				t.Fatalf("expected mrs to exit %d after %s, got %d", want, s.name, got)
			}
			assertNotExists(t, editing)
			assertNoPlaintextUnder(t, l.Temp, "the-secret-value")

			if got := l.export("personal", pwFile); !strings.Contains(got, "the-secret-value") {
				t.Fatalf("expected the vault to be unchanged, got %q", got)
			}
		})
	}
}

// Closing the terminal just after leaving the editor sends SIGHUP before mrs has
// read the edit back and saved it. The editor leaves a named pipe in the file's
// place, so that mrs waits in that read until the test writes the edit.
func TestASignalAfterTheEditorReturnsDoesNotDiscardTheEdit(t *testing.T) {
	l := newLab(t)
	pwFile := l.seedVault("personal", "a password", "a key\na value\n")
	ready := filepath.Join(filepath.Dir(l.Home), "editor-ready")
	l.Setenv("FAKE_EDITOR_READY", ready)
	l.Setenv("FAKE_EDITOR_MODE", "pipe")

	cmd := l.Start("edit", "-v", "personal", "-p", pwFile)
	waitForFile(t, ready)
	editing := readFile(t, ready)
	var pipe *os.File
	waitFor(t, 15*time.Second, func() bool {
		if fi, err := os.Lstat(editing); err != nil || fi.Mode()&os.ModeNamedPipe == 0 {
			return false
		}
		// Refused until mrs has the other end open.
		var err error
		pipe, err = os.OpenFile(editing, os.O_WRONLY|syscall.O_NONBLOCK, 0)
		return err == nil
	}, "mrs did not read the edit back")
	defer func() { _ = pipe.Close() }()

	if err := cmd.Process.Signal(syscall.SIGHUP); err != nil {
		t.Fatalf("failed to signal mrs: %s", err)
	}
	// Give mrs time to remove the file wrongly. A slow mrs can hide a fault
	// here, but cannot fail the test.
	for range 50 {
		if _, err := os.Lstat(editing); err != nil {
			t.Fatalf("the editor's file was removed before the edit was read: %s", err)
		}
		time.Sleep(10 * time.Millisecond)
	}
	if _, err := pipe.WriteString("b key\nb value\n"); err != nil {
		t.Fatalf("mrs stopped reading the edit: %s", err)
	}
	_ = pipe.Close()
	waitForExit(t, cmd)

	if got := l.export("personal", pwFile); got != "b key\nb value\n" {
		t.Fatalf("expected the edit to be saved, got %q", got)
	}
	assertNotExists(t, editing)
}

func TestNoPlaintextIsLeftAfterAnOrdinarySession(t *testing.T) {
	l := newLab(t)
	pwFile := l.seedVault("personal", "a password", "a key\nthe-secret-value\n")
	l.editorAppends("b key\nb-value\n")

	l.Run("edit", "-v", "personal", "-p", pwFile).AssertOK()
	l.Run("add", "-v", "personal", "-p", pwFile).AssertOK()

	assertNoPlaintextUnder(t, l.Temp, "the-secret-value", "b-value")
	assertNoPlaintextUnder(t, l.VaultDir(), "the-secret-value", "b-value")
	entries, err := os.ReadDir(filepath.Join(l.Temp, "mrs"))
	if err == nil && len(entries) != 0 {
		t.Fatalf("expected no session directories under %s, got %v", l.Temp, entries)
	}
}
