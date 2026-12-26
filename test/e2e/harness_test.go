// Package e2e runs the compiled mrs binary against a real filesystem, real
// encryption and a scriptable editor process. Nothing is mocked.
package e2e

import (
	"bytes"
	"context"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

var (
	// mrsBin is the path to the mrs binary under test.
	mrsBin string
	// editorBin is the path to the scriptable fake editor.
	editorBin string
)

// TestMain builds the binary under test and the fake editor once.
func TestMain(m *testing.M) {
	os.Exit(runMain(m))
}

func runMain(m *testing.M) int {
	buildDir, err := os.MkdirTemp("", "mrs-e2e-build")
	if err != nil {
		fmt.Fprintf(os.Stderr, "failed to create build dir: %s\n", err)
		return 1
	}
	defer func() { _ = os.RemoveAll(buildDir) }()

	mrsBin = filepath.Join(buildDir, "mrs")
	if err := build(mrsBin, "../.."); err != nil {
		fmt.Fprintf(os.Stderr, "failed to build mrs: %s\n", err)
		return 1
	}
	editorBin = filepath.Join(buildDir, "fake-editor")
	if err := build(editorBin, "./testdata/fakeeditor"); err != nil {
		fmt.Fprintf(os.Stderr, "failed to build fake editor: %s\n", err)
		return 1
	}
	return m.Run()
}

// The go command does not know that this package tests a binary built from the
// rest of the module, so it would answer with a cached pass after a change. It
// does re-run a package when a file that a test read has changed, so this reads
// every source file. It must be a test: reads in TestMain before m.Run are not
// recorded.
func TestTheModuleSourceIsRead(t *testing.T) {
	n, err := readModuleSource("../..")
	if err != nil {
		t.Fatalf("failed to read the module source: %s", err)
	}
	// A walk that found nothing, as after a change of layout, would allow stale
	// passes again.
	if n < 10 {
		t.Fatalf("expected the module's source files to be read, got %d", n)
	}
}

// readModuleSource opens every source file in the module and reports how many
// it read.
func readModuleSource(dir string) (int, error) {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return 0, err
	}
	defer func() { _ = root.Close() }()

	var n int
	err = fs.WalkDir(root.FS(), ".", func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if name := d.Name(); name == ".git" || name == "dist" {
				return fs.SkipDir
			}
			return nil
		}
		if strings.HasSuffix(p, ".go") || d.Name() == "go.mod" || d.Name() == "go.sum" {
			f, err := root.Open(p)
			if err != nil {
				return err
			}
			n++
			return f.Close()
		}
		return nil
	})
	return n, err
}

func build(out, pkg string) error {
	cmd := exec.Command("go", "build", "-o", out, pkg)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("%w: %s", err, stderr.String())
	}
	return nil
}

// lab is an isolated installation of mrs: its own vault directory, temporary
// directory, home directory and environment.
type lab struct {
	t        *testing.T
	Home     string // MRS_HOME
	Temp     string // MRS_TEMP
	UserHome string // HOME
	Env      map[string]string
}

// newLab returns a new lab and marks the test parallel. Labs share nothing, and
// deriving a key takes long enough that running in parallel matters.
func newLab(t *testing.T) *lab {
	t.Helper()
	t.Parallel()
	root := t.TempDir()
	l := &lab{
		t:        t,
		Home:     filepath.Join(root, "mrs-home"),
		Temp:     filepath.Join(root, "mrs-temp"),
		UserHome: filepath.Join(root, "user-home"),
		Env:      map[string]string{},
	}
	for _, d := range []string{l.Home, l.Temp, l.UserHome} {
		if err := os.MkdirAll(d, 0700); err != nil {
			t.Fatalf("failed to create %s: %s", d, err)
		}
	}
	// mrs gets no variables but these, so that a test can unset one.
	l.Env["MRS_HOME"] = l.Home
	l.Env["MRS_TEMP"] = l.Temp
	l.Env["HOME"] = l.UserHome
	l.Env["PATH"] = os.Getenv("PATH")
	l.Env["EDITOR"] = editorBin
	l.Env["FAKE_EDITOR_MODE"] = "noop"
	return l
}

// VaultDir returns the directory in which mrs stores vault files.
func (l *lab) VaultDir() string { return filepath.Join(l.Home, "vaults") }

// Setenv sets an environment variable for every subsequent mrs invocation.
func (l *lab) Setenv(k, v string) { l.Env[k] = v }

// Unsetenv removes an environment variable from every subsequent mrs invocation.
func (l *lab) Unsetenv(k string) { delete(l.Env, k) }

// WriteFile writes a file inside the lab's root and returns its path.
func (l *lab) WriteFile(name, content string) string {
	l.t.Helper()
	p := filepath.Join(filepath.Dir(l.Home), name)
	if err := os.MkdirAll(filepath.Dir(p), 0700); err != nil {
		l.t.Fatalf("failed to create dir for %s: %s", p, err)
	}
	if err := os.WriteFile(p, []byte(content), 0600); err != nil {
		l.t.Fatalf("failed to write %s: %s", p, err)
	}
	return p
}

// PasswordFile writes a password file and returns its path.
func (l *lab) PasswordFile(name, password string) string {
	return l.WriteFile(name, password)
}

func (l *lab) environ() []string {
	env := make([]string, 0, len(l.Env))
	for k, v := range l.Env {
		env = append(env, k+"="+v)
	}
	return env
}

// result is the observable outcome of running mrs: what a shell would see.
type result struct {
	t        *testing.T
	Args     []string
	Stdout   string
	Stderr   string
	ExitCode int
}

// with returns the lab rebound to a subtest's t, so that subtests can share a
// lab and still fail on their own.
func (l *lab) with(t *testing.T) *lab {
	t.Helper()
	c := *l
	c.t = t
	return &c
}

// configured gives a command the lab's environment and working directory.
func (l *lab) configured(cmd *exec.Cmd) *exec.Cmd {
	cmd.Env = l.environ()
	cmd.Dir = l.UserHome
	return cmd
}

// Run executes mrs with the given arguments and an empty stdin.
func (l *lab) Run(args ...string) *result {
	l.t.Helper()
	return l.RunStdin("", args...)
}

// RunStdin executes mrs with the given arguments, feeding stdin from a pipe,
// which is not a terminal.
func (l *lab) RunStdin(stdin string, args ...string) *result {
	l.t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cmd := l.configured(exec.CommandContext(ctx, mrsBin, args...))
	cmd.Stdin = strings.NewReader(stdin)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	// A killed mrs may leave its stdin copy unfinished; WaitDelay unsticks it.
	cmd.WaitDelay = time.Second

	err := cmd.Run()
	if ctx.Err() != nil {
		l.t.Fatalf("mrs %v timed out; it is probably waiting for input\nstdout:\n%s\nstderr:\n%s",
			args, stdout.String(), stderr.String())
	}
	if cmd.ProcessState == nil {
		l.t.Fatalf("failed to start mrs %v: %s", args, err)
	}
	return &result{
		t:        l.t,
		Args:     args,
		Stdout:   stdout.String(),
		Stderr:   stderr.String(),
		ExitCode: cmd.ProcessState.ExitCode(),
	}
}

// Start launches mrs without waiting for it, so that a test can interrupt it
// mid-session. Its output goes nowhere, so that waiting for it does not block
// on an editor that outlives it.
func (l *lab) Start(args ...string) *exec.Cmd {
	l.t.Helper()
	cmd := l.configured(exec.Command(mrsBin, args...))
	if err := cmd.Start(); err != nil {
		l.t.Fatalf("failed to start mrs %v: %s", args, err)
	}
	return cmd
}

// hangingEdit starts an editing session that sits in the editor with the
// decrypted file on disk, and waits until the editor is running. The fake
// editor writes the path of the file it was given into ready.
func (l *lab) hangingEdit(ready, name, pwFile string) *exec.Cmd {
	l.t.Helper()
	l.Setenv("FAKE_EDITOR_MODE", "hang")
	l.Setenv("FAKE_EDITOR_READY", ready)
	cmd := l.Start("edit", "-v", name, "-p", pwFile)
	waitForFile(l.t, ready)
	return cmd
}

// waitFor polls until cond holds, and fails the test with msg when it has not
// within the timeout.
func waitFor(t *testing.T, timeout time.Duration, cond func() bool, msg string) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal(msg)
}

func waitForFile(t *testing.T, p string) {
	t.Helper()
	waitFor(t, 15*time.Second, func() bool {
		_, err := os.Stat(p)
		return err == nil
	}, "timed out waiting for "+p)
}

// Vaults returns the names of all files in the vault directory, not only vaults.
func (l *lab) Vaults() []string {
	l.t.Helper()
	entries, err := os.ReadDir(l.VaultDir())
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		l.t.Fatalf("failed to read vault dir: %s", err)
	}
	var names []string
	for _, e := range entries {
		names = append(names, e.Name())
	}
	return names
}

// VaultPath returns the path of the single vault file whose name matches, and
// fails the test if there is not exactly one.
func (l *lab) VaultPath(name string) string {
	l.t.Helper()
	matches, err := filepath.Glob(filepath.Join(l.VaultDir(), name+".*"))
	if err != nil {
		l.t.Fatalf("failed to glob for vault %s: %s", name, err)
	}
	vaults := make([]string, 0, len(matches))
	for _, m := range matches {
		switch filepath.Ext(m) {
		case ".lock", ".tmp":
			continue
		}
		vaults = append(vaults, m)
	}
	if len(vaults) != 1 {
		l.t.Fatalf("expected exactly 1 vault file for %s, found %v (all files: %v)", name, vaults, l.Vaults())
	}
	return vaults[0]
}

// addVault adds an empty vault non-interactively and returns its password file.
func (l *lab) addVault(name, password string) string {
	l.t.Helper()
	pwFile := l.PasswordFile(name+".pw", password)
	l.Run("vault", "add", name, "-p", pwFile).AssertOK()
	return pwFile
}

// seedVault adds a vault holding contents and returns its password file.
func (l *lab) seedVault(name, password, contents string) string {
	l.t.Helper()
	pwFile := l.PasswordFile(name+".pw", password)
	importFile := l.WriteFile(name+".import", contents)
	l.Run("vault", "add", name, "-p", pwFile, "-i", importFile).AssertOK()
	return pwFile
}

// editorWrites makes the next editor session replace the file with content.
func (l *lab) editorWrites(content string) {
	l.Setenv("FAKE_EDITOR_MODE", "replace")
	l.Setenv("FAKE_EDITOR_CONTENT", content)
}

// editorAppends makes the next editor session append content to the file.
func (l *lab) editorAppends(content string) {
	l.Setenv("FAKE_EDITOR_MODE", "append")
	l.Setenv("FAKE_EDITOR_CONTENT", content)
}

// captureEditorInput makes the next editor session save a copy of what mrs
// handed it, and returns a function that reads that copy.
func (l *lab) captureEditorInput() func() string {
	l.t.Helper()
	p := filepath.Join(filepath.Dir(l.Home), "editor-input")
	l.Setenv("FAKE_EDITOR_CAPTURE", p)
	return func() string { return readFile(l.t, p) }
}

// export returns a vault's decrypted contents.
func (l *lab) export(name, pwFile string) string {
	l.t.Helper()
	return l.Run("export", "-v", name, "-p", pwFile).AssertOK().Stdout
}

func (r *result) describe() string {
	return fmt.Sprintf("mrs %s\nexit: %d\nstdout:\n%s\nstderr:\n%s",
		strings.Join(r.Args, " "), r.ExitCode, r.Stdout, r.Stderr)
}

func (r *result) AssertOK() *result {
	r.t.Helper()
	if r.ExitCode != 0 {
		r.t.Fatalf("expected success, got exit %d\n%s", r.ExitCode, r.describe())
	}
	return r
}

// AssertFailed asserts that mrs exited with any status but 0.
func (r *result) AssertFailed() *result {
	r.t.Helper()
	if r.ExitCode == 0 {
		r.t.Fatalf("expected failure, got exit 0\n%s", r.describe())
	}
	return r
}

// AssertUsageError asserts the status mrs gives a wrong invocation.
func (r *result) AssertUsageError() *result {
	r.t.Helper()
	if r.ExitCode != 2 {
		r.t.Fatalf("expected exit 2 for a wrong invocation, got exit %d\n%s", r.ExitCode, r.describe())
	}
	return r
}

// AssertStdout asserts that stdout contains the given substring.
func (r *result) AssertStdout(want string) *result {
	r.t.Helper()
	if !strings.Contains(r.Stdout, want) {
		r.t.Fatalf("expected stdout to contain %q\n%s", want, r.describe())
	}
	return r
}

// AssertStdoutEquals asserts stdout exactly, after trimming a trailing newline.
func (r *result) AssertStdoutEquals(want string) *result {
	r.t.Helper()
	if got := strings.TrimSuffix(r.Stdout, "\n"); got != want {
		r.t.Fatalf("expected stdout %q, got %q\n%s", want, got, r.describe())
	}
	return r
}

// AssertStdoutExactly asserts stdout byte for byte, including its final newline.
func (r *result) AssertStdoutExactly(want string) *result {
	r.t.Helper()
	if r.Stdout != want {
		r.t.Fatalf("expected stdout %q, got %q\n%s", want, r.Stdout, r.describe())
	}
	return r
}

func (r *result) AssertStderr(want string) *result {
	r.t.Helper()
	if !strings.Contains(r.Stderr, want) {
		r.t.Fatalf("expected stderr to contain %q\n%s", want, r.describe())
	}
	return r
}

// AssertNoOutput asserts that neither stdout nor stderr contains the given
// substring.
func (r *result) AssertNoOutput(unwanted string) *result {
	r.t.Helper()
	if strings.Contains(r.Stdout, unwanted) || strings.Contains(r.Stderr, unwanted) {
		r.t.Fatalf("expected output not to contain %q\n%s", unwanted, r.describe())
	}
	return r
}

func assertFileMode(t *testing.T, p string, want os.FileMode) {
	t.Helper()
	fi, err := os.Stat(p)
	if err != nil {
		t.Fatalf("failed to stat %s: %s", p, err)
	}
	if got := fi.Mode().Perm(); got != want {
		t.Fatalf("expected %s to have mode %o, got %o", p, want, got)
	}
}

func assertNotExists(t *testing.T, p string) {
	t.Helper()
	if _, err := os.Stat(p); !os.IsNotExist(err) {
		t.Fatalf("expected %s not to exist (stat err: %v)", p, err)
	}
}

func readFile(t *testing.T, p string) string {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatalf("failed to read %s: %s", p, err)
	}
	return string(b)
}
