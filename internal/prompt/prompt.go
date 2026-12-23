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
	"syscall"

	"golang.org/x/term"

	"github.com/andornaut/mrs/internal/config"
)

// promptOut is where prompts go when a test captures them. Only tests assign
// it; when it is nil, openPrompt opens the terminal.
var promptOut io.Writer

// openPrompt returns where a prompt is written: the terminal itself.
//
// Not stdout, which carries the secrets that `export` and `search` write, and
// not stderr either: a prompt written there is gone whenever stderr is
// redirected, and `mrs export -v work 2>/dev/null` would sit waiting for a
// password with nothing on screen. sudo, ssh and gpg all write to the terminal
// for this reason. There is no fallback, because a prompt nobody can see is not
// a prompt: mrs asks on the terminal or reports that it cannot ask.
//
// The caller closes what is returned.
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

// promptOutput returns the terminal to write a prompt to, or the error each
// asking function wraps with its own remedy: errNoTerminal when stdin is not a
// terminal, and openPrompt's errNoPrompt-wrapping error otherwise. Stdin is
// checked first because asking a terminal that is not there makes the driver
// report EINVAL, which reaches the user as "inappropriate ioctl for device"
// and names neither the cause nor a remedy.
func promptOutput() (io.WriteCloser, error) {
	if !isTerminal(int(os.Stdin.Fd())) {
		return nil, errNoTerminal
	}
	return openPrompt()
}

// ttyPath is the terminal a prompt is written to. A variable so that a test can
// point it at a path that cannot be opened; only tests reassign it.
var ttyPath = "/dev/tty"

// errNoPrompt reports that there was nowhere to write a prompt: stdin is a
// terminal, but the process has no controlling terminal to ask on. Like
// errNoTerminal it means mrs cannot ask, so a caller that owns a flag which
// supplies the value non-interactively names it.
var errNoPrompt = errors.New("the terminal could not be opened to write a prompt on")

// nopWriteCloser lets a test's buffer stand in for the terminal, which the
// prompt closes and a buffer cannot.
type nopWriteCloser struct{ io.Writer }

func (nopWriteCloser) Close() error { return nil }

// isTerminal reports whether a file descriptor is a terminal. A variable for
// the same reason: without it, the branch that writes the password prompt is
// unreachable from a test, because a test's stdin is never a terminal.
var isTerminal = term.IsTerminal

// Confirm asks msg and reports whether the answer was "y". assumeYes answers it
// without asking, for a caller whose --yes flag was given.
//
// Without a terminal there is nobody to ask, so this reports errNoTerminal
// rather than taking the safe answer: a caller that takes it would exit
// successfully having done nothing, which reads as "done" to the script that
// ran it. Only an answer of "y" is yes, so a stray line cannot destroy a vault.
func Confirm(assumeYes bool, msg string) (bool, error) {
	if assumeYes {
		return true, nil
	}
	out, err := promptOutput()
	if err != nil {
		return false, fmt.Errorf("cannot ask %q: %w. Use --yes to answer it", msg, err)
	}
	defer func() { _ = out.Close() }()
	_, _ = fmt.Fprintf(out, "%s (y/n) [n]: ", msg)
	return scanTrimmedLine() == "y", nil
}

// Editor opens the file at p using a text editor
func Editor(p string) error {
	argv := config.Editor()
	args := slices.Concat(argv[1:], []string{p})
	cmd := exec.Command(argv[0], args...)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	// An editor a person is going to type into needs the terminal rather than
	// whatever the streams were redirected to, for the reason a prompt does:
	// `mrs edit > log` would otherwise draw the editor's screen into the log
	// and hand the editor a stdout that is not a terminal, which the default
	// editor refuses outright.
	//
	// Only when stdin is a terminal. A run without one is a scripted one, whose
	// editor is not drawing a screen and may well be reading or writing those
	// streams on purpose, so it keeps the ones it was given. And a terminal
	// that cannot be opened leaves them alone too: unlike a prompt, which has
	// nowhere else to go, an editor still runs on the streams it inherited.
	if isTerminal(int(os.Stdin.Fd())) {
		if tty, err := os.OpenFile(ttyPath, os.O_RDWR, 0); err == nil {
			defer func() { _ = tty.Close() }()
			cmd.Stdin, cmd.Stdout, cmd.Stderr = tty, tty, tty
		}
	}
	cmd.Dir = filepath.Dir(p)
	if err := cmd.Run(); err != nil {
		// Name the editor, because the failure is usually a mistyped or unset
		// $EDITOR rather than anything to do with the secrets being edited.
		return fmt.Errorf("editor \"%s\" failed: %w", strings.Join(argv, " "), err)
	}
	return nil
}

// errNoTerminal reports that a prompt had nowhere to read from. Callers that
// own a flag which supplies the value non-interactively test for it, so that
// they can name that flag in the error.
var errNoTerminal = errors.New("stdin is not a terminal")

// askPassword prompts the user to enter a password without echoing their input.
// The caller is responsible for wiping the returned slice.
func askPassword(msg string) ([]byte, error) {
	fd := int(os.Stdin.Fd())
	out, err := promptOutput()
	if err != nil {
		return nil, fmt.Errorf("cannot prompt for %q: %w", msg, err)
	}
	defer func() { _ = out.Close() }()
	_, _ = fmt.Fprint(out, msg+": ")
	// term.ReadPassword switches echo off and back on again when it returns, so
	// only a run that never returns leaves it off. The state is recorded for
	// RestoreTerminal, which the signal handler calls.
	forget := rememberTerminal(fd)
	stopWatching := reEchoOffOnResume(fd, func() { _, _ = fmt.Fprint(out, "\n"+msg+": ") })
	b, err := term.ReadPassword(fd)
	stopWatching()
	forget()
	// Since user input is not echoed, we must add a newline manually
	_, _ = fmt.Fprint(out, "\n")
	if err != nil {
		return nil, fmt.Errorf("input error: %w", err)
	}
	return b, nil
}

// reEchoOffOnResume switches echo off again, and calls reprompt, each time mrs
// is resumed after a stop while a password is being read. Ctrl-Z stops mrs
// with echo off; the shell then restores the settings it keeps, with echo on,
// and `fg` would otherwise resume the prompt showing the password as it is
// typed. It returns the function that stops watching, which returns once no
// reprompt is running.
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

// terminalState is the state to put the terminal back into, recorded while a
// prompt has echo switched off. A mutex rather than a channel because
// RestoreTerminal is called from the signal handler while the prompt may still
// be reading.
var (
	terminalMu    sync.Mutex
	terminalFd    int
	terminalState *term.State
)

// rememberTerminal records the terminal's state so that RestoreTerminal can put
// it back, and returns the function that forgets it again. A state that could
// not be read is not recorded, and restoring then does nothing.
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
// it, and does nothing when no prompt is open. A prompt switches echo off, and
// a signal that ends mrs while one is open would otherwise leave the shell it
// returns to echoing nothing of what is typed.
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

// scanTrimmedLine reads one line from stdin, trimmed. Nothing readable, whether
// end of input or a terminal that went away mid-question, reads as an empty
// answer: Confirm answers "no" to a question it could not hear, which is the
// safe answer and not a failure, so there is no read error to report.
func scanTrimmedLine() string {
	scanner := bufio.NewScanner(os.Stdin)
	scanner.Scan()
	return strings.TrimSpace(scanner.Text())
}
