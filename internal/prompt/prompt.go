package prompt

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"

	"golang.org/x/term"

	"github.com/andornaut/mrs/internal/config"
)

// promptOut is a test seam: when set, prompts are written to it instead of the
// terminal.
var promptOut io.Writer

// openPrompt opens the terminal to write a prompt on; the caller closes it. A
// prompt on stdout would mix with secrets, and one on stderr would be invisible
// when stderr is redirected, so there is no fallback to either.
func openPrompt() (io.WriteCloser, error) {
	if promptOut != nil {
		return nopWriteCloser{promptOut}, nil
	}
	f, err := os.OpenFile(ttyPath, os.O_WRONLY, 0)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", errNoPrompt, err)
	}
	return f, nil
}

// promptOutput is openPrompt for a prompt answered on stdin. It returns
// errNoTerminal when stdin is not a terminal, where reading a password would
// fail with "inappropriate ioctl for device".
func promptOutput() (io.WriteCloser, error) {
	if !isTerminal(int(os.Stdin.Fd())) {
		return nil, errNoTerminal
	}
	return openPrompt()
}

// ttyPath is a variable so that a test can point it at a path that cannot be
// opened.
var ttyPath = "/dev/tty"

// errNoPrompt reports that stdin is a terminal but the process has no
// controlling terminal to write a prompt on.
var errNoPrompt = errors.New("the terminal could not be opened to write a prompt on")

// nopWriteCloser gives promptOut the Close that the terminal has.
type nopWriteCloser struct{ io.Writer }

func (nopWriteCloser) Close() error { return nil }

// isTerminal is a variable so that a test, whose stdin is not a terminal, can
// reach the code that prompts.
var isTerminal = term.IsTerminal

// Confirm asks msg and reports whether the answer was "y" or "yes", in any case.
// assumeYes answers it without asking.
//
// When mrs cannot ask, this is an error rather than a no: a command that did
// nothing and exited 0 would tell a script that its work was done.
func Confirm(assumeYes bool, msg string) (bool, error) {
	if assumeYes {
		return true, nil
	}
	out, err := promptOutput()
	if err != nil {
		return false, fmt.Errorf("cannot ask %q: %w. Use --yes to answer it", msg, err)
	}
	defer func() { _ = out.Close() }()
	_, _ = fmt.Fprintf(out, "%s [y/N]: ", msg)
	answer := strings.ToLower(scanTrimmedLine())
	return answer == "y" || answer == "yes", nil
}

var editorHasTerminal atomic.Bool

// EditorHasTerminal reports whether an editor is running on the terminal, for
// the signal handler to tell a key pressed in the editor from one meant for mrs.
func EditorHasTerminal() bool { return editorHasTerminal.Load() }

// Editor opens the file at p in the user's text editor and waits for it to exit.
func Editor(p string) error {
	argv := config.Editor()
	args := slices.Concat(argv[1:], []string{p})
	cmd := exec.Command(argv[0], args...)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	// The editor gets the terminal, so that `mrs edit > log` does not draw its
	// screen into the log. Without a terminal on stdin the run is scripted, and
	// the editor may use the streams it inherits on purpose.
	if isTerminal(int(os.Stdin.Fd())) {
		if tty, err := os.OpenFile(ttyPath, os.O_RDWR, 0); err == nil {
			defer func() { _ = tty.Close() }()
			cmd.Stdin, cmd.Stdout, cmd.Stderr = tty, tty, tty
		}
		editorHasTerminal.Store(true)
		defer editorHasTerminal.Store(false)
	}
	cmd.Dir = filepath.Dir(p)
	if err := cmd.Run(); err != nil {
		// The error names the editor, because the usual cause is a mistyped
		// $EDITOR.
		return fmt.Errorf("editor \"%s\" failed: %w", strings.Join(argv, " "), err)
	}
	return nil
}

// errNoTerminal reports that a prompt had nowhere to read an answer from.
var errNoTerminal = errors.New("stdin is not a terminal")

// askPassword prompts for a password without echoing it. The caller wipes the
// returned slice.
func askPassword(msg string) ([]byte, error) {
	fd := int(os.Stdin.Fd())
	out, err := promptOutput()
	if err != nil {
		return nil, fmt.Errorf("cannot prompt for %q: %w", msg, err)
	}
	defer func() { _ = out.Close() }()
	_, _ = fmt.Fprint(out, msg+": ")
	// term.ReadPassword restores echo when it returns. RestoreTerminal does so
	// when a signal ends mrs first.
	forget := rememberTerminal(fd)
	stopWatching := reEchoOffOnResume(fd, func() { _, _ = fmt.Fprint(out, "\n"+msg+": ") })
	b, err := term.ReadPassword(fd)
	stopWatching()
	forget()
	// The user's newline was not echoed.
	_, _ = fmt.Fprint(out, "\n")
	if err != nil {
		return nil, fmt.Errorf("input error: %w", err)
	}
	return b, nil
}

// reEchoOffOnResume switches echo off again, and calls reprompt, each time mrs
// resumes after a stop while a password is being read. The shell switches echo
// back on while mrs is stopped, so after Ctrl-Z and `fg` the password would
// otherwise show as it is typed. The returned function stops watching, and
// returns once no reprompt is running.
func reEchoOffOnResume(fd int, reprompt func()) func() {
	resumed := make(chan os.Signal, 1)
	signal.Notify(resumed, syscall.SIGCONT)
	done := make(chan struct{})
	var wg sync.WaitGroup
	wg.Go(func() {
		for {
			select {
			case <-resumed:
				_ = disableEcho(fd)
				reprompt()
			case <-done:
				return
			}
		}
	})
	return func() {
		signal.Stop(resumed)
		close(done)
		wg.Wait()
	}
}

// terminalState is the state to restore while a prompt has echo switched off,
// and otherwise nil. The signal handler reads it while a prompt is open.
var (
	terminalMu    sync.Mutex
	terminalFd    int
	terminalState *term.State
)

// rememberTerminal records the terminal's state for RestoreTerminal, and returns
// the function that forgets it. A state that cannot be read is not recorded.
func rememberTerminal(fd int) func() {
	state, err := term.GetState(fd)
	if err != nil {
		return func() {}
	}
	terminalMu.Lock()
	terminalFd, terminalState = fd, state
	terminalMu.Unlock()
	return func() {
		terminalMu.Lock()
		terminalState = nil
		terminalMu.Unlock()
	}
}

// RestoreTerminal puts the terminal back the way an open password prompt found
// it, and does nothing when no prompt is open. Without it, a signal that ends
// mrs during a prompt would leave the shell with echo off.
func RestoreTerminal() error {
	terminalMu.Lock()
	defer terminalMu.Unlock()
	if terminalState == nil {
		return nil
	}
	state := terminalState
	terminalState = nil
	return term.Restore(terminalFd, state)
}

// scanTrimmedLine reads one line from stdin, trimmed. A read error or end of
// input reads as an empty line, which Confirm takes as no.
func scanTrimmedLine() string {
	scanner := bufio.NewScanner(os.Stdin)
	scanner.Scan()
	return strings.TrimSpace(scanner.Text())
}
