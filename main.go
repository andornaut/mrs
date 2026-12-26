package main

import (
	"fmt"
	"os"
	"os/signal"
	"sync"
	"syscall"

	"github.com/andornaut/mrs/cmd"
	"github.com/andornaut/mrs/internal/fs"
	"github.com/andornaut/mrs/internal/prompt"
	"github.com/andornaut/mrs/internal/secret"
	"github.com/andornaut/mrs/internal/version"
)

func main() {
	os.Exit(run())
}

func run() int {
	// The signal handler and the deferred call can run at the same time; the
	// second waits for the first.
	var once sync.Once
	cleanup := func() { once.Do(removeSecretsAndRestoreTerminal) }
	defer cleanup()

	// Remove decrypted secrets when a signal ends mrs. SIGHUP arrives when an
	// ssh session drops with an editor open. SIGKILL cannot be caught, so it
	// leaves secrets being edited in the temporary directory.
	c := make(chan os.Signal, len(cmd.Signals))
	signal.Notify(c, cmd.Signals...)
	go func() {
		for s := range c {
			// Ctrl-C and Ctrl-\ reach every process on the terminal. While an
			// editor is open they are meant for it, and ending mrs would remove
			// the file being edited. If one kills the editor, mrs ends through
			// ExitCode.
			if (s == syscall.SIGINT || s == syscall.SIGQUIT) && prompt.EditorHasTerminal() {
				continue
			}
			// Before the cleanup, which would remove an edit not yet read back.
			secret.FinishSave()
			cleanup()
			os.Exit(cmd.SignalExitCode(s))
		}
	}()

	cmd.Cmd.Version = version.Version
	return cmd.ExitCode(cmd.Cmd.Execute())
}

func removeSecretsAndRestoreTerminal() {
	// First, so that nothing about the terminal can delay it.
	if err := fs.RemoveTempDir(); err != nil {
		fmt.Fprintf(os.Stderr, "SECURITY WARNING: a directory that contains secrets was not removed: %s\n", err)
	}
	if err := prompt.RestoreTerminal(); err != nil {
		fmt.Fprintf(os.Stderr, "Warning: the terminal was not restored: %s\n", err)
	}
}
