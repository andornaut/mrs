// Command fake-editor stands in for $EDITOR in the end-to-end tests. Environment
// variables script what it does:
//
//	FAKE_EDITOR_MODE     what to do with the file, one of the cases below
//	                     (default: noop)
//	FAKE_EDITOR_CONTENT  the content used by the replace and append modes
//	FAKE_EDITOR_CAPTURE  if set, a path to copy the file to before editing it
//	FAKE_EDITOR_STAT     if set, a path to write the file's path and mode, and
//	                     its directory's mode, to
//	FAKE_EDITOR_READY    if set, a path to write the file's path to once the
//	                     editor is running; the hang mode ends when it is removed
//	FAKE_EDITOR_EXPECT_ARGS  if set, the arguments that must precede the file
package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

func main() {
	os.Exit(run())
}

func run() int {
	args := os.Args[1:]
	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, "fake-editor: expected a file to edit")
		return 2
	}
	p := args[len(args)-1]
	if want, ok := os.LookupEnv("FAKE_EDITOR_EXPECT_ARGS"); ok {
		if got := strings.Join(args[:len(args)-1], " "); got != want {
			fmt.Fprintf(os.Stderr, "fake-editor: expected arguments %q, got %q\n", want, got)
			return 2
		}
	}

	b, err := os.ReadFile(p)
	if err != nil {
		fmt.Fprintf(os.Stderr, "fake-editor: could not read %s: %s\n", p, err)
		return 2
	}
	original := string(b)

	if capture := os.Getenv("FAKE_EDITOR_CAPTURE"); capture != "" {
		if err := os.WriteFile(capture, b, 0600); err != nil {
			fmt.Fprintf(os.Stderr, "fake-editor: could not capture to %s: %s\n", capture, err)
			return 2
		}
	}

	if stat := os.Getenv("FAKE_EDITOR_STAT"); stat != "" {
		if err := writeStat(stat, p); err != nil {
			fmt.Fprintf(os.Stderr, "fake-editor: %s\n", err)
			return 2
		}
	}

	if ready := os.Getenv("FAKE_EDITOR_READY"); ready != "" {
		if err := signalReady(ready, p); err != nil {
			fmt.Fprintf(os.Stderr, "fake-editor: could not signal readiness: %s\n", err)
			return 2
		}
	}

	content := os.Getenv("FAKE_EDITOR_CONTENT")
	var updated string
	switch mode := os.Getenv("FAKE_EDITOR_MODE"); mode {
	case "", "noop":
		return 0
	case "replace":
		updated = content
	case "append":
		updated = original
		if updated != "" && !strings.HasSuffix(updated, "\n") {
			updated += "\n"
		}
		updated += content
	case "clear":
		updated = ""
	case "delete":
		if err := os.Remove(p); err != nil {
			fmt.Fprintf(os.Stderr, "fake-editor: could not remove %s: %s\n", p, err)
			return 2
		}
		return 0
	case "pipe":
		// A named pipe in the file's place makes mrs wait, when it reads the
		// file back, until the test writes to it.
		if err := os.Remove(p); err != nil {
			fmt.Fprintf(os.Stderr, "fake-editor: could not remove %s: %s\n", p, err)
			return 2
		}
		if err := syscall.Mkfifo(p, 0600); err != nil {
			fmt.Fprintf(os.Stderr, "fake-editor: could not create a pipe at %s: %s\n", p, err)
			return 2
		}
		return 0
	case "hang":
		// An editor the user has left open. It outlives mrs, so it ends when
		// the test's directory is removed.
		for deadline := time.Now().Add(time.Minute); time.Now().Before(deadline); {
			if _, err := os.Stat(os.Getenv("FAKE_EDITOR_READY")); err != nil {
				return 0
			}
			time.Sleep(100 * time.Millisecond)
		}
		return 0
	case "fail":
		fmt.Fprintln(os.Stderr, "fake-editor: failing on purpose")
		return 1
	default:
		fmt.Fprintf(os.Stderr, "fake-editor: unknown mode %q\n", mode)
		return 2
	}

	if err := os.WriteFile(p, []byte(updated), 0600); err != nil {
		fmt.Fprintf(os.Stderr, "fake-editor: could not write %s: %s\n", p, err)
		return 2
	}
	return 0
}

// signalReady writes p to out by renaming, so that a test that polls for out
// never reads it empty.
func signalReady(out, p string) error {
	tmp := out + ".tmp"
	if err := os.WriteFile(tmp, []byte(p), 0600); err != nil {
		return err
	}
	return os.Rename(tmp, out)
}

func writeStat(out, p string) error {
	fi, err := os.Stat(p)
	if err != nil {
		return err
	}
	di, err := os.Stat(filepath.Dir(p))
	if err != nil {
		return err
	}
	return os.WriteFile(out, fmt.Appendf(nil, "file=%04o dir=%04o path=%s\n",
		fi.Mode().Perm(), di.Mode().Perm(), p), 0600)
}
