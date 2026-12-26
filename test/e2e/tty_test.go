package e2e

import (
	"bufio"
	"bytes"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/creack/pty"
	"golang.org/x/term"
)

// These tests run mrs on a pseudo-terminal, without which it asks nothing.

// ttyResult is the outcome of a run on a terminal. Output holds stdout and
// stderr interleaved, and the echo of the answer the test typed.
type ttyResult struct {
	t        *testing.T
	Args     []string
	Output   string
	ExitCode int
}

// RunTTY runs mrs with a pseudo-terminal for its standard streams, which holds
// answer until mrs reads it.
func (l *lab) RunTTY(answer string, args ...string) *ttyResult {
	l.t.Helper()
	return l.runTTY(nil, answer, args...)
}

// runTTY is RunTTY with configure, which when not nil adjusts the command before
// it is given the terminal.
func (l *lab) runTTY(configure func(*exec.Cmd), answer string, args ...string) *ttyResult {
	l.t.Helper()
	cmd := l.configured(exec.Command(mrsBin, args...))
	if configure != nil {
		configure(cmd)
	}

	f, err := pty.Start(cmd)
	if err != nil {
		l.t.Fatalf("failed to start mrs %v on a terminal: %s", args, err)
	}
	defer func() { _ = f.Close() }()

	if _, err := f.WriteString(answer); err != nil {
		l.t.Fatalf("failed to write %q to the terminal: %s", answer, err)
	}

	// In the background, so that mrs cannot block writing to a terminal nobody
	// reads.
	out := make(chan string, 1)
	go func() {
		var buf bytes.Buffer
		// The error is ignored because Linux reports EIO, not EOF, once the
		// child is gone.
		_, _ = io.Copy(&buf, f)
		out <- buf.String()
	}()

	if !waitOrKill(cmd) {
		l.t.Fatalf("mrs %v timed out on a terminal; it is probably waiting for input\noutput:\n%s", args, <-out)
	}
	return &ttyResult{t: l.t, Args: args, Output: <-out, ExitCode: cmd.ProcessState.ExitCode()}
}

// waitOrKill waits for mrs to end, killing it after 30 seconds, and reports
// whether it ended on its own.
func waitOrKill(cmd *exec.Cmd) bool {
	done := make(chan struct{})
	go func() { defer close(done); _ = cmd.Wait() }()
	select {
	case <-done:
		return true
	case <-time.After(30 * time.Second):
		_ = cmd.Process.Kill()
		<-done
		return false
	}
}

func (r *ttyResult) describe() string {
	return fmt.Sprintf("mrs %s\nexit: %d\noutput:\n%s", strings.Join(r.Args, " "), r.ExitCode, r.Output)
}

func (r *ttyResult) AssertOK() *ttyResult {
	r.t.Helper()
	if r.ExitCode != 0 {
		r.t.Fatalf("expected success, got exit %d\n%s", r.ExitCode, r.describe())
	}
	return r
}

// AssertFailed asserts the status mrs gives a command that ran and failed.
func (r *ttyResult) AssertFailed() *ttyResult {
	r.t.Helper()
	if r.ExitCode != 1 {
		r.t.Fatalf("expected exit 1\n%s", r.describe())
	}
	return r
}

func (r *ttyResult) AssertOutput(want string) *ttyResult {
	r.t.Helper()
	if !strings.Contains(r.Output, want) {
		r.t.Fatalf("expected the terminal to show %q\n%s", want, r.describe())
	}
	return r
}

func (r *ttyResult) AssertNoOutput(unwanted string) *ttyResult {
	r.t.Helper()
	if strings.Contains(r.Output, unwanted) {
		r.t.Fatalf("expected the terminal not to show %q\n%s", unwanted, r.describe())
	}
	return r
}

// Declining is a normal outcome, so mrs exits 0. Answering "y" is tested too, so
// that a Confirm that always answers no fails.
func TestDeleteIsCancelledByAnAnswerOfNo(t *testing.T) {
	l := newLab(t)
	l.addVault("personal", "a password")

	l.RunTTY("n\n", "vault", "rm", "personal").
		AssertOK().
		AssertOutput("Delete vault personal? [y/N]: ").
		AssertOutput("Cancelled").
		AssertNoOutput("Deleted vault")
	l.Run("vault", "ls").AssertOK().AssertStdoutEquals("personal")

	l.RunTTY("y\n", "vault", "rm", "personal").
		AssertOK().
		AssertOutput("Deleted vault personal").
		AssertNoOutput("Cancelled")
	l.Run("vault", "ls").AssertOK().AssertStdoutEquals("")
}

func TestEmptyingAVaultIsCancelledByAnAnswerOfNo(t *testing.T) {
	l := newLab(t)
	contents := "a key\na value\n\nb key\nb value\n"
	pwFile := l.seedVault("personal", "a password", contents)
	l.Setenv("FAKE_EDITOR_MODE", "clear")

	l.RunTTY("n\n", "edit", "-v", "personal", "-p", pwFile).
		AssertOK().
		AssertOutput("Delete 2 secrets, leaving vault personal empty? [y/N]: ").
		AssertOutput("Cancelled").
		AssertNoOutput("Saved changes")
	l.Run("export", "-v", "personal", "-p", pwFile).AssertOK().AssertStdoutExactly(contents)

	l.RunTTY("y\n", "edit", "-v", "personal", "-p", pwFile).
		AssertOK().
		AssertOutput("Saved changes to vault personal").
		AssertNoOutput("Cancelled")
	l.Run("export", "-v", "personal", "-p", pwFile).AssertOK().AssertStdoutEquals("")
}

// A signal waits for a save, but not for the answer to the question before it:
// the user deleted every secret, so there is no text to lose.
func TestASignalAtTheEmptyingConfirmationDoesNotWaitForAnAnswer(t *testing.T) {
	l := newLab(t)
	pwFile := l.seedVault("personal", "a password", "a key\na value\n")
	l.Setenv("FAKE_EDITOR_MODE", "clear")

	cmd := l.configured(exec.Command(mrsBin, "edit", "-v", "personal", "-p", pwFile))
	f, err := pty.Start(cmd)
	if err != nil {
		t.Fatalf("failed to start mrs on a terminal: %s", err)
	}
	defer func() { _ = f.Close() }()
	if out, err := bufio.NewReader(f).ReadString('?'); err != nil {
		t.Fatalf("expected a confirmation, got %q: %s", out, err)
	}
	if err := cmd.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatalf("failed to signal mrs: %s", err)
	}
	waitForExit(t, cmd)
	if got, want := cmd.ProcessState.ExitCode(), 128+int(syscall.SIGTERM); got != want {
		t.Errorf("expected exit %d, got %d", want, got)
	}
	if got := l.export("personal", pwFile); got != "a key\na value\n" {
		t.Errorf("expected the vault to be unchanged, got %q", got)
	}
}

func TestATypedPasswordIsCheckedBeforeItIsConfirmed(t *testing.T) {
	l := newLab(t)

	l.RunTTY("short\n", "vault", "add", "personal").
		AssertFailed().
		AssertOutput("password must contain at least 8 characters").
		AssertNoOutput("Confirm password")
	l.Run("vault", "ls").AssertOK().AssertStdoutEquals("")

	l.RunTTY("a good password\na good password\n", "vault", "add", "personal").
		AssertOK().
		AssertOutput("Confirm password").
		AssertOutput("Added vault personal")
}

// A typo would otherwise encrypt the vault under a password its owner does not
// know.
func TestTwoTypedPasswordsThatDisagreeAreRefused(t *testing.T) {
	l := newLab(t)

	l.RunTTY("a good password\na different password\n", "vault", "add", "personal").
		AssertFailed().
		AssertOutput("Confirm password").
		AssertOutput("password mismatch").
		AssertNoOutput("Added vault")
	l.Run("vault", "ls").AssertOK().AssertStdoutEquals("")
}

// change-password asks for two passwords, so the one it refused is named.
func TestARefusedNewPasswordIsNamed(t *testing.T) {
	l := newLab(t)
	l.addVault("personal", "a password")

	l.RunTTY("a password\nshort\n", "vault", "change-password", "personal").
		AssertFailed().
		AssertOutput("invalid new password: password must contain at least 8 characters").
		AssertNoOutput("Confirm password")
}

func TestAWrongCurrentPasswordIsRefusedBeforeANewOneIsAskedFor(t *testing.T) {
	l := newLab(t)
	l.addVault("personal", "a password")

	l.RunTTY("wrong password\n", "vault", "change-password", "personal").
		AssertFailed().
		AssertOutput("failed to decrypt vault personal: the password is wrong").
		AssertNoOutput("New password")
}

// Redirecting stderr must not leave mrs waiting for a password with nothing on
// screen, and redirecting stdout must capture the secrets alone.
func TestPromptsGoToTheTerminalWhateverIsRedirected(t *testing.T) {
	l := newLab(t)
	l.seedVault("personal", "a password", "a key\na value\n")
	stdout, stderr := filepath.Join(l.UserHome, "stdout"), filepath.Join(l.UserHome, "stderr")

	r := l.runTTYDiverting(func(cmd *exec.Cmd, f *os.File) {
		cmd.Stdout = f
		errFile, err := os.Create(stderr)
		if err != nil {
			t.Fatalf("failed to create %s: %s", stderr, err)
		}
		t.Cleanup(func() { _ = errFile.Close() })
		cmd.Stderr = errFile
	}, stdout, "a password\n", "export", "-v", "personal")

	r.AssertOK().AssertOutput("Password for vault personal")
	if got := readFile(t, stdout); got != "a key\na value\n" {
		t.Errorf("expected the secrets alone on stdout, got %q", got)
	}
	if got := readFile(t, stderr); got != "" {
		t.Errorf("expected nothing on stderr, got %q", got)
	}
}

// runTTYDiverting is RunTTY with an output stream redirected to a new file at
// path, which divert assigns to the command.
func (l *lab) runTTYDiverting(divert func(*exec.Cmd, *os.File), path, answer string, args ...string) *ttyResult {
	l.t.Helper()
	f, err := os.Create(path)
	if err != nil {
		l.t.Fatalf("failed to create %s: %s", path, err)
	}
	defer func() { _ = f.Close() }()

	return l.runTTY(func(cmd *exec.Cmd) { divert(cmd, f) }, answer, args...)
}

func divertStdout(cmd *exec.Cmd, f *os.File) { cmd.Stdout = f }

// `mrs edit > log` must not draw the editor's screen into the log.
func TestTheEditorIsGivenTheTerminalNotARedirectedStdout(t *testing.T) {
	l := newLab(t)
	pwFile := l.seedVault("personal", "a password", "a key\na value\n")
	l.Setenv("EDITOR", "sh -c 'echo EDITOR-DREW-THIS'")

	log := filepath.Join(l.UserHome, "log")
	r := l.runTTYDiverting(divertStdout, log, "", "edit", "-v", "personal", "-p", pwFile)
	r.AssertOK()

	if got := readFile(t, log); strings.Contains(got, "EDITOR-DREW-THIS") {
		t.Errorf("the editor drew into the redirected stdout: %q", got)
	}
	if !strings.Contains(r.Output, "EDITOR-DREW-THIS") {
		t.Errorf("expected the editor's output on the terminal, got %q", r.Output)
	}
}

// A password prompt switches echo off. A signal that ends mrs must switch it back
// on, or the shell would not show what is typed.
func TestASignalAtThePasswordPromptRestoresTheTerminal(t *testing.T) {
	l := newLab(t)
	l.seedVault("personal", "a password", "a key\na value\n")

	for _, tt := range []struct {
		name string
		sig  syscall.Signal
		code int
	}{
		{"SIGINT", syscall.SIGINT, 130},
		{"SIGTERM", syscall.SIGTERM, 143},
		{"SIGHUP", syscall.SIGHUP, 129},
		{"SIGQUIT", syscall.SIGQUIT, 131},
	} {
		t.Run(tt.name, func(t *testing.T) {
			// Opened before mrs starts, so that its settings are read before the
			// prompt changes them.
			ptmx, tty, err := pty.Open()
			if err != nil {
				t.Fatalf("failed to open a terminal: %s", err)
			}
			defer func() { _ = ptmx.Close() }()
			// The two ends of a pty share one set of terminal settings.
			fd := int(ptmx.Fd())
			before := terminalState(t, fd)

			cmd := l.configured(exec.Command(mrsBin, "export", "-v", "personal"))
			cmd.Stdin, cmd.Stdout, cmd.Stderr = tty, tty, tty
			cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Setctty: true}
			if err := cmd.Start(); err != nil {
				t.Fatalf("failed to start mrs on a terminal: %s", err)
			}
			// Closed here, so that the master sees the child go.
			_ = tty.Close()

			// So that mrs cannot block writing to a terminal nobody reads.
			go func() { _, _ = io.Copy(io.Discard, ptmx) }()

			// The prompt changes the settings.
			waitForTerminalState(t, fd, func(s string) bool { return s != before })
			if err := cmd.Process.Signal(tt.sig); err != nil {
				t.Fatalf("failed to signal mrs: %s", err)
			}
			waitForExit(t, cmd)
			if got := cmd.ProcessState.ExitCode(); got != tt.code {
				t.Errorf("expected exit %d, got %d", tt.code, got)
			}
			waitForTerminalState(t, fd, func(s string) bool { return s == before })
		})
	}
}

// While Ctrl-Z has mrs stopped at a password prompt, the shell switches echo back
// on. Resuming must switch it off again, or the password is shown as it is
// typed.
func TestAPasswordPromptResumedAfterAStopHidesTheInputAgain(t *testing.T) {
	l := newLab(t)
	l.seedVault("personal", "a password", "a key\na value\n")

	ptmx, tty, err := pty.Open()
	if err != nil {
		t.Fatalf("failed to open a terminal: %s", err)
	}
	defer func() { _ = ptmx.Close() }()
	fd := int(ptmx.Fd())
	shellState, err := term.GetState(fd)
	if err != nil {
		t.Fatalf("failed to read the terminal state: %s", err)
	}
	before := terminalState(t, fd)

	cmd := l.configured(exec.Command(mrsBin, "export", "-v", "personal"))
	cmd.Stdin, cmd.Stdout, cmd.Stderr = tty, tty, tty
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Setctty: true}
	if err := cmd.Start(); err != nil {
		t.Fatalf("failed to start mrs on a terminal: %s", err)
	}
	_ = tty.Close()
	var (
		mu     sync.Mutex
		output bytes.Buffer
	)
	go func() {
		buf := make([]byte, 4096)
		for {
			n, err := ptmx.Read(buf)
			mu.Lock()
			output.Write(buf[:n])
			mu.Unlock()
			if err != nil {
				return
			}
		}
	}()
	prompts := func() int {
		mu.Lock()
		defer mu.Unlock()
		return strings.Count(output.String(), "Password for vault personal:")
	}

	waitForTerminalState(t, fd, func(s string) bool { return s != before })
	prompting := terminalState(t, fd)

	// What a shell does between Ctrl-Z and fg.
	if err := cmd.Process.Signal(syscall.SIGSTOP); err != nil {
		t.Fatalf("failed to stop mrs: %s", err)
	}
	if err := term.Restore(fd, shellState); err != nil {
		t.Fatalf("failed to restore the shell's terminal state: %s", err)
	}
	if err := cmd.Process.Signal(syscall.SIGCONT); err != nil {
		t.Fatalf("failed to resume mrs: %s", err)
	}

	waitForTerminalState(t, fd, func(s string) bool { return s == prompting })
	// Asked again, because the shell has written below the first prompt.
	waitFor(t, 10*time.Second, func() bool { return prompts() >= 2 }, "the prompt was not asked again")
	_ = cmd.Process.Signal(syscall.SIGINT)
	waitForExit(t, cmd)
}

func waitForExit(t *testing.T, cmd *exec.Cmd) {
	t.Helper()
	if !waitOrKill(cmd) {
		t.Fatal("mrs did not exit after the signal")
	}
}

// terminalState returns the terminal's settings as a string that can be
// compared, because term.State does not export them.
func terminalState(t *testing.T, fd int) string {
	t.Helper()
	state, err := term.GetState(fd)
	if err != nil {
		t.Fatalf("failed to read the terminal state: %s", err)
	}
	return fmt.Sprintf("%+v", *state)
}

func waitForTerminalState(t *testing.T, fd int, want func(string) bool) {
	t.Helper()
	waitFor(t, 10*time.Second, func() bool { return want(terminalState(t, fd)) },
		"the terminal settings did not reach the expected state")
}

// Ctrl-C and Ctrl-\ reach every process on the terminal, so one pressed to
// stop a command run from the editor reaches mrs as well. It must not end mrs,
// which would remove the file being edited.
func TestAnInterruptKeyPressedInTheEditorDoesNotEndTheSession(t *testing.T) {
	for _, tt := range []struct {
		name string
		code int
	}{
		{"INT", 130},
		{"QUIT", 131},
	} {
		t.Run(tt.name, func(t *testing.T) {
			l := newLab(t)
			pwFile := l.seedVault("personal", "a password", "a key\na value\n")

			// "kill 0" signals the process group, as the terminal does. The
			// sleep gives mrs the time to act on the signal while it can still
			// tell that the editor is running.
			survives := l.WriteFile("survives.sh",
				"trap '' "+tt.name+"; kill -"+tt.name+" 0; sleep 1; printf 'b key\\nb value\\n' >> \"$1\"\n")
			l.Setenv("EDITOR", "sh "+survives)
			l.RunTTY("", "add", "-v", "personal", "-p", pwFile).
				AssertOK().
				AssertOutput("1 secret added")

			// An editor that the key does end still ends mrs, with the status
			// of the signal.
			dies := l.WriteFile("dies.sh", "kill -"+tt.name+" $$\n")
			l.Setenv("EDITOR", "sh "+dies)
			if r := l.RunTTY("", "add", "-v", "personal", "-p", pwFile); r.ExitCode != tt.code {
				t.Fatalf("expected exit %d\n%s", tt.code, r.describe())
			}

			if got := l.export("personal", pwFile); got != "a key\na value\n\nb key\nb value\n" {
				t.Fatalf("expected the first session alone to be saved, got %q", got)
			}
		})
	}
}
