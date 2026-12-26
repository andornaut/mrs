package e2e

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Which variable wins over which is tested in internal/config.

// editorStat is what the fake editor saw while the plaintext file was open.
type editorStat struct {
	FileMode string
	DirMode  string
	Path     string
}

// editSession runs an edit and returns what the fake editor saw.
func (l *lab) editSession(name, pwFile string) editorStat {
	l.t.Helper()
	statFile := filepath.Join(filepath.Dir(l.Home), "editor-stat")
	l.Setenv("FAKE_EDITOR_STAT", statFile)
	l.Run("edit", "-v", name, "-p", pwFile).AssertOK()

	raw := strings.TrimSpace(readFile(l.t, statFile))
	var s editorStat
	for _, field := range strings.SplitN(raw, " ", 3) {
		k, v, found := strings.Cut(field, "=")
		if !found {
			l.t.Fatalf("expected the editor to report file, dir and path, got %q", raw)
		}
		switch k {
		case "file":
			s.FileMode = v
		case "dir":
			s.DirMode = v
		case "path":
			s.Path = v
		}
	}
	if s.Path == "" || s.DirMode == "" {
		l.t.Fatalf("expected the editor to report file, dir and path, got %q", raw)
	}
	return s
}

func assertDirMode(t *testing.T, p string, want os.FileMode) {
	t.Helper()
	fi, err := os.Stat(p)
	if err != nil {
		t.Fatalf("failed to stat %s: %s", p, err)
	}
	if !fi.IsDir() {
		t.Fatalf("expected %s to be a directory", p)
	}
	assertFileMode(t, p, want)
}

func TestTheHomeDirectoryIsUsedWhenNothingElseIsSet(t *testing.T) {
	l := newLab(t)
	l.Unsetenv("MRS_HOME")
	l.Unsetenv("XDG_DATA_HOME")

	l.Run("vault", "add", "personal", "-p", l.PasswordFile("pw", "a password")).AssertOK()

	assertDirMode(t, filepath.Join(l.UserHome, ".local", "share", "mrs", "vaults"), 0700)
}

func TestAnUnusableHomeIsReportedByEveryCommand(t *testing.T) {
	l := newLab(t)
	pwFile := l.PasswordFile("pw", "a password")
	notADir := l.WriteFile("not-a-dir", "")
	l.Setenv("MRS_HOME", notADir)

	for _, args := range [][]string{
		{"vault", "ls"},
		{"vault", "default"},
		{"vault", "add", "personal", "-p", pwFile},
		{"export", "-v", "personal", "-p", pwFile},
		{"search", "-v", "personal", "-p", pwFile, "anything"},
	} {
		l.Run(args...).AssertFailed().AssertStderr("not a directory")
	}
}

func TestPlaintextIsEditedUnderMrsTemp(t *testing.T) {
	l := newLab(t)
	pwFile := l.seedVault("personal", "a password", "a key\na value\n")

	s := l.editSession("personal", pwFile)

	if !strings.HasPrefix(s.Path, l.Temp) {
		t.Fatalf("expected the decrypted file under MRS_TEMP (%s), got %q", l.Temp, s.Path)
	}
	if s.FileMode != "0600" {
		t.Fatalf("expected the decrypted file to be readable only by its owner, got %q", s.FileMode)
	}
	if s.DirMode != "0700" {
		t.Fatalf("expected the decrypted file's directory to be private, got %q", s.DirMode)
	}
	if filepath.Dir(s.Path) == l.Temp {
		t.Fatalf("expected a directory of its own below %s, got %q", l.Temp, s.Path)
	}
	// The parent of the per-run directories is private too.
	assertDirMode(t, filepath.Join(l.Temp, "mrs"), 0700)
}

func TestAnUnusableTempIsReported(t *testing.T) {
	l := newLab(t)
	pwFile := l.seedVault("personal", "a password", "a key\nthe-secret-value\n")
	notADir := l.WriteFile("not-a-dir", "")
	l.Setenv("MRS_TEMP", notADir)

	// It must not fall back to somewhere less private.
	l.Run("edit", "-v", "personal", "-p", pwFile).
		AssertFailed().
		AssertStderr("not a directory").
		AssertNoOutput("the-secret-value")

	// A command that never needs a temporary file is unaffected.
	l.Run("export", "-v", "personal", "-p", pwFile).
		AssertOK().
		AssertStdout("the-secret-value")
}

func TestTheDefaultVaultNameSelectsAmongSeveral(t *testing.T) {
	l := newLab(t)
	workPw := l.seedVault("work", "a password", "work key\nwork-value\n")
	l.seedVault("home", "a password", "home key\nhome-value\n")
	l.Setenv("MRS_DEFAULT_VAULT_NAME", "work")

	// "home" is the first in the directory.
	l.Run("vault", "default").AssertOK().AssertStdoutEquals("work")
	l.Run("search", "-p", workPw, "work").AssertOK().AssertStdout("work-value")

	l.editorAppends("added key\nadded-value\n")
	l.Run("add", "-p", workPw).AssertOK().AssertStderr("added to vault work")
	if got := l.export("home", l.PasswordFile("home2.pw", "a password")); strings.Contains(got, "added-value") {
		t.Fatal("expected the configured vault to be used, not the first in the directory")
	}
}

func TestTheVaultSubcommandsRequireANamedVault(t *testing.T) {
	l := newLab(t)
	pwFile := l.addVault("work", "a password")
	l.Setenv("MRS_DEFAULT_VAULT_NAME", "work")

	for _, args := range [][]string{
		{"vault", "change-password", "-p", pwFile},
		{"vault", "rm"},
	} {
		l.Run(args...).AssertUsageError().AssertStderr("requires the name of a vault")
	}
}

func TestTheOnlyVaultIsUsedWhenNoneIsNamed(t *testing.T) {
	l := newLab(t)
	pwFile := l.seedVault("solo", "a password", "a key\nsolo-value\n")

	l.Run("search", "-p", pwFile, "a key").AssertOK().AssertStdout("solo-value")
	l.Run("edit", "-p", pwFile).AssertOK().AssertStderr("vault solo")
}

func TestAnExplicitVaultOverridesTheDefaultVaultName(t *testing.T) {
	l := newLab(t)
	l.seedVault("work", "a password", "work key\nwork-value\n")
	homePw := l.seedVault("home", "a password", "home key\nhome-value\n")
	l.Setenv("MRS_DEFAULT_VAULT_NAME", "work")

	l.Run("export", "-v", "home", "-p", homePw).
		AssertOK().
		AssertStdoutExactly("home key\nhome-value\n")
}

func TestTheDefaultVaultNameMustNameAVaultExactly(t *testing.T) {
	l := newLab(t)
	l.seedVault("personal", "a password", "a key\na value\n")

	// Unlike --vault, which accepts "pers".
	for _, name := range []string{"pers", "personal2", "absent"} {
		l.Setenv("MRS_DEFAULT_VAULT_NAME", name)
		l.Run("vault", "default").
			AssertFailed().
			AssertStderr("not found").
			AssertStderr("MRS_DEFAULT_VAULT_NAME must name a vault exactly")
	}

	l.Setenv("MRS_DEFAULT_VAULT_NAME", "personal")
	l.Run("vault", "default").AssertOK().AssertStdoutEquals("personal")
}

func TestEachRunGetsItsOwnTemporaryDirectory(t *testing.T) {
	l := newLab(t)
	pwFile := l.seedVault("personal", "a password", "a key\na value\n")

	first := l.editSession("personal", pwFile)
	second := l.editSession("personal", pwFile)

	if filepath.Dir(first.Path) == filepath.Dir(second.Path) {
		t.Fatalf("expected each run its own directory, got %q twice", filepath.Dir(first.Path))
	}
	assertNotExists(t, first.Path)
	assertNotExists(t, second.Path)
	assertNoPlaintextUnder(t, l.Temp, "a value")
}

// Exit status 1 is a failure, 2 a wrong invocation and 3 a search that matched
// nothing. stdout stays empty, so that a caller redirecting it captures secrets
// or nothing.
func TestAFailureHasItsExitCodeAndIsReportedOnStderrAlone(t *testing.T) {
	l := newLab(t)
	pwFile := l.seedVault("work", "a password", "a key\nthe-secret-value\n")
	wrong := l.PasswordFile("wrong.pw", "not the password")
	absent := filepath.Join(l.UserHome, "absent")

	for _, c := range []struct {
		desc string
		args []string
		want int
	}{
		{"missing vault", []string{"export", "-v", "nope", "-p", pwFile}, 1},
		{"wrong password", []string{"export", "-v", "work", "-p", wrong}, 1},
		{"missing password file", []string{"export", "-v", "work", "-p", absent}, 1},
		{"no password to read", []string{"export", "-v", "work"}, 1},
		{"no answer to confirm", []string{"vault", "rm", "work"}, 1},
		{"invalid pattern", []string{"search", "-v", "work", "-p", pwFile, "["}, 1},
		{"duplicate vault", []string{"vault", "add", "work", "-p", pwFile}, 1},
		{"invalid vault name", []string{"vault", "add", "bad name", "-p", pwFile}, 1},
		{"weak password", []string{"vault", "add", "new", "-p", l.PasswordFile("short.pw", "short")}, 1},
		{"rename missing source", []string{"vault", "rename", "nope", "other"}, 1},
		{"delete missing vault", []string{"vault", "rm", "nope"}, 1},
		{"prefix cannot delete", []string{"vault", "rm", "wor"}, 1},
		{"prefix cannot re-key", []string{"vault", "change-password", "wor", "-p", pwFile}, 1},
		{"no command", nil, 2},
		{"unknown command", []string{"bogus"}, 2},
		{"no subcommand", []string{"vault"}, 2},
		{"unknown subcommand", []string{"vault", "bogus"}, 2},
		{"unknown flag", []string{"vault", "ls", "--bogus"}, 2},
		{"operand ls does not take", []string{"vault", "ls", "extra"}, 2},
		{"operand export does not take", []string{"export", "-p", pwFile, "work"}, 2},
		{"operand add does not take", []string{"add", "-p", pwFile, "my key"}, 2},
		{"operand edit does not take", []string{"edit", "-p", pwFile, "my key"}, 2},
		{"rename too few args", []string{"vault", "rename", "onlyone"}, 2},
		{"search without a term", []string{"search", "-v", "work", "-p", pwFile}, 2},
		{"search found nothing", []string{"search", "-v", "work", "-p", pwFile, "zzz"}, 3},
	} {
		t.Run(c.desc, func(t *testing.T) {
			r := l.with(t).Run(c.args...)
			if r.ExitCode != c.want {
				t.Errorf("expected exit %d\n%s", c.want, r.describe())
			}
			if r.Stdout != "" {
				t.Errorf("expected nothing on stdout, got %q", r.Stdout)
			}
			if r.Stderr == "" {
				t.Errorf("expected the failure to be explained on stderr, got nothing")
			}
		})
	}
}

func TestOnlyDataIsWrittenToStdoutWhenACommandSucceeds(t *testing.T) {
	l := newLab(t)
	pwFile := l.seedVault("work", "a password", "a key\na value\n")
	l.editorAppends("added key\nadded value\n")

	for _, c := range []struct {
		desc string
		args []string
		want string
	}{
		{"vault-add", []string{"vault", "add", "second", "-p", pwFile}, ""},
		{"add", []string{"add", "-v", "second", "-p", pwFile}, ""},
		{"edit", []string{"edit", "-v", "second", "-p", pwFile}, ""},
		{"rename", []string{"vault", "rename", "second", "third"}, ""},
		{"change-password", []string{"vault", "change-password", "third", "-p", pwFile, "-n", pwFile}, ""},
		{"rm", []string{"vault", "rm", "third", "--yes"}, ""},
		{"ls", []string{"vault", "ls"}, "work\n"},
		{"get-default", []string{"vault", "default"}, "work\n"},
		{"export", []string{"export", "-v", "work", "-p", pwFile}, "a key\na value\n"},
	} {
		t.Run(c.desc, func(t *testing.T) {
			r := l.with(t).Run(c.args...).AssertOK()
			if r.Stdout != c.want {
				t.Errorf("expected stdout %q, got %q\n%s", c.want, r.Stdout, r.describe())
			}
			if c.want == "" && r.Stderr == "" {
				t.Errorf("expected the outcome to be reported on stderr, got nothing")
			}
		})
	}
}

func TestSeveralVaultsWithNoDefaultAreNotGuessedBetween(t *testing.T) {
	l := newLab(t)
	pwFile := l.seedVault("work", "a password", "a key\na value\n")
	l.seedVault("home", "a password", "a key\na value\n")

	for _, args := range [][]string{
		{"add", "-p", pwFile},
		{"edit", "-p", pwFile},
		{"search", "-p", pwFile, "a key"},
		{"export", "-p", pwFile},
		{"vault", "default"},
	} {
		l.Run(args...).
			AssertFailed().
			AssertStderr("several vaults exist").
			AssertStderr("MRS_DEFAULT_VAULT_NAME")
	}

	l.Run("export", "-v", "work", "-p", pwFile).AssertOK().AssertStdout("a value")
	l.Setenv("MRS_DEFAULT_VAULT_NAME", "work")
	l.Run("export", "-p", pwFile).AssertOK().AssertStdout("a value")
}

func TestUsageIsPrintedForAWrongInvocationOnly(t *testing.T) {
	l := newLab(t)
	pwFile := l.seedVault("work", "a password", "a key\na value\n")

	for _, args := range [][]string{
		{},
		{"vault"},
		{"bogus"},
		{"vault", "bogus"},
		{"vault", "ls", "--bogus"},
		{"vault", "rename", "one"},
	} {
		r := l.Run(args...).AssertFailed().AssertStderr("Usage:")
		if r.Stdout != "" {
			t.Errorf("mrs %v wrote %q to stdout, want the usage on stderr", args, r.Stdout)
		}
	}

	l.Run("export", "-v", "nope", "-p", pwFile).
		AssertFailed().
		AssertNoOutput("Usage:")

	// Help that was asked for goes to stdout, so that `mrs --help | less` works.
	for _, args := range [][]string{{"--help"}, {"vault", "--help"}, {"help"}} {
		r := l.Run(args...).AssertOK().AssertStdout("Available Commands:")
		if r.Stderr != "" {
			t.Errorf("mrs %v wrote %q to stderr, want the help on stdout", args, r.Stderr)
		}
	}
}

// The editor runs in the directory of the file it is given, so a relative path
// to that file would name nothing.
func TestARelativeTempDirectoryReachesTheEditor(t *testing.T) {
	l := newLab(t)
	pwFile := l.addVault("personal", "a password")
	l.Setenv("MRS_TEMP", "relative-temp")
	l.editorWrites("a key\na value\n")

	l.Run("edit", "-v", "personal", "-p", pwFile).AssertOK()

	if got := l.export("personal", pwFile); got != "a key\na value\n" {
		t.Fatalf("expected the edit to be saved, got %q", got)
	}
}
