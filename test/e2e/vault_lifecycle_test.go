package e2e

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestAddWritesAnEncryptedFile(t *testing.T) {
	l := newLab(t)
	pwFile := l.PasswordFile("pw", "correct horse battery staple")

	l.Run("vault", "add", "personal", "-p", pwFile).
		AssertOK().
		AssertStderr("Added vault personal")

	p := l.VaultPath("personal")
	salt, ok := strings.CutPrefix(filepath.Base(p), "personal.")
	if !ok {
		t.Fatalf("expected the vault file to be named personal.<salt>, got %q", filepath.Base(p))
	}
	if len(salt) != 32 {
		t.Fatalf("expected a 32 character salt in the filename, got %q", salt)
	}
	assertFileMode(t, p, 0600)
	assertDirMode(t, l.VaultDir(), 0700)
	// An empty vault's ciphertext is still a 12 byte nonce and a 16 byte tag.
	if got := readFile(t, p); len(got) < 28 {
		t.Fatalf("expected ciphertext in the vault file, got %d bytes", len(got))
	}
}

func TestListPathsPrintsAbsolutePaths(t *testing.T) {
	l := newLab(t)
	l.addVault("personal", "a password")

	l.Run("vault", "ls", "--path").AssertOK().AssertStdoutEquals(l.VaultPath("personal"))

	// -p is --password-file on other commands, so --path has no short form.
	for _, args := range [][]string{
		{"vault", "ls", "-p"},
		{"vault", "default", "-p"},
	} {
		l.Run(args...).AssertFailed().AssertStderr("unknown shorthand flag")
	}
}

func TestAddRejectsADuplicateName(t *testing.T) {
	l := newLab(t)
	pwFile := l.addVault("personal", "a password")

	l.Run("vault", "add", "personal", "-p", pwFile).
		AssertFailed().
		AssertStderr("already exists")

	if names := l.Vaults(); len(names) != 2 { // the vault and its lock file
		t.Fatalf("expected the failed add to leave no extra files, found %v", names)
	}
}

// The limit on a name leaves room for the salt and for the suffix of an atomic
// write's temporary file.
func TestTheLongestNameFitsInAFilename(t *testing.T) {
	l := newLab(t)
	l.addVault(strings.Repeat("a", 200), "a password")
}

func TestAddChecksWhatItCanBeforeAskingForAPassword(t *testing.T) {
	l := newLab(t)

	// Without --password-file, reaching the password prompt would fail with
	// "stdin is not a terminal".
	l.Run("vault", "add", "bad name").
		AssertFailed().
		AssertStderr(`invalid vault name "bad name": use only ASCII letters, digits`).
		AssertNoOutput("terminal")

	l.Run("vault", "add", "personal", "-i", filepath.Join(l.UserHome, "absent")).
		AssertFailed().
		AssertStderr("could not read from import file").
		AssertNoOutput("terminal")

	if names := l.Vaults(); len(names) != 0 {
		t.Fatalf("expected no files to be created, found %v", names)
	}

	l.addVault("personal", "a password")
	l.Run("vault", "add", "personal").
		AssertFailed().
		AssertStderr(`a vault named "personal" already exists`).
		AssertNoOutput("terminal")
}

func TestDefaultPrintsTheOnlyVault(t *testing.T) {
	l := newLab(t)
	l.addVault("personal", "a password")

	l.Run("vault", "default").AssertOK().AssertStdoutEquals("personal")
	l.Run("vault", "default", "--path").AssertOK().AssertStdoutEquals(l.VaultPath("personal"))
}

// A visible file that names no vault is reported, so that a vault file renamed
// by hand does not vanish silently.
func TestListWarnsAboutStrayFilesAndSkipsItsOwnQuietly(t *testing.T) {
	l := newLab(t)
	l.addVault("personal", "a password")
	vaultFile := filepath.Base(l.VaultPath("personal"))

	stray := []string{
		"README.md",
		"personal.backup",
		"saltless",
		// A backup that an earlier release wrote.
		vaultFile + ".bak",
	}
	// The lock file that adding the vault left is skipped too.
	quiet := []string{".DS_Store", ".personal.swp", vaultFile + ".1234.tmp"}
	for _, name := range slices.Concat(stray, quiet) {
		if err := os.WriteFile(filepath.Join(l.VaultDir(), name), []byte("x"), 0600); err != nil {
			t.Fatalf("failed to write %s: %s", name, err)
		}
	}

	r := l.Run("vault", "ls").AssertOK().AssertStdoutEquals("personal")
	for _, name := range stray {
		r.AssertStderr("ignoring \"" + filepath.Join(l.VaultDir(), name) + "\"")
	}
	if got := strings.Count(r.Stderr, "\n"); got != len(stray) {
		t.Errorf("expected %d warnings, got %d\n%s", len(stray), got, r.describe())
	}
}

// A symlink to a vault on a drive that is not mounted is still a vault. That it
// holds its name is tested in internal/vault.
func TestAVaultWhoseTargetIsAwayIsListedAndRemovable(t *testing.T) {
	l := newLab(t)
	pwFile := l.addVault("personal", "a password")
	link := filepath.Join(l.VaultDir(), "away."+strings.Repeat("A", 32))
	if err := os.Symlink(filepath.Join(l.UserHome, "unmounted", "vault"), link); err != nil {
		t.Fatalf("failed to create the symlink: %s", err)
	}

	l.Run("vault", "ls").
		AssertOK().
		AssertStdoutEquals("away\npersonal").
		AssertStderr("symlink whose target is not there")
	l.Run("export", "-v", "away", "-p", pwFile).AssertFailed()

	l.Run("vault", "rm", "away", "--yes").AssertOK()
	l.Run("vault", "ls").AssertOK().AssertStdoutEquals("personal")
}

func TestRenamePreservesTheSecrets(t *testing.T) {
	l := newLab(t)
	pwFile := l.seedVault("personal", "a password", "a key\na value\n")

	l.Run("vault", "rename", "personal", "renamed").
		AssertOK().
		AssertStderr("Renamed vault personal to renamed")

	l.Run("vault", "ls").AssertOK().AssertStdoutEquals("renamed")
	if got := l.export("renamed", pwFile); !strings.Contains(got, "a value") {
		t.Fatalf("expected the renamed vault to keep its secrets, got %q", got)
	}
}

func TestRenameRejectsAnExistingTargetName(t *testing.T) {
	l := newLab(t)
	l.addVault("personal", "a password")
	l.addVault("work", "a password")

	l.Run("vault", "rename", "personal", "work").
		AssertFailed().
		AssertStderr("already exists")
	l.Run("vault", "ls").AssertOK().AssertStdoutEquals("personal\nwork")
}

func TestRenameRejectsAnInvalidTargetName(t *testing.T) {
	l := newLab(t)
	l.addVault("personal", "a password")

	l.Run("vault", "rename", "personal", "../escape").
		AssertFailed().
		AssertStderr("invalid vault name")
	l.Run("vault", "ls").AssertOK().AssertStdoutEquals("personal")
}

func TestRenameRejectsIdenticalNames(t *testing.T) {
	l := newLab(t)
	l.addVault("personal", "a password")

	l.Run("vault", "rename", "personal", "personal").
		AssertFailed().
		AssertStderr(`the source and target vault names cannot both be "personal"`)
	l.Run("vault", "ls").AssertOK().AssertStdoutEquals("personal")
}

func TestDeleteRemovesTheVaultWhenConfirmed(t *testing.T) {
	l := newLab(t)
	l.addVault("personal", "a password")
	vaultPath := l.VaultPath("personal")

	l.Run("vault", "rm", "personal", "--yes").
		AssertOK().
		AssertStderr("Deleted vault personal")

	assertNotExists(t, vaultPath)
	l.Run("vault", "ls").AssertOK().AssertStdoutEquals("")
}

// A pipe cannot answer a question, whatever it holds. Exiting 0 without asking
// would tell a script that the vault was deleted.
func TestDeleteWithoutAnAnswerKeepsTheVault(t *testing.T) {
	l := newLab(t)
	l.addVault("personal", "a password")

	l.RunStdin("y\n", "vault", "rm", "personal").
		AssertFailed().
		AssertStderr("stdin is not a terminal").
		AssertStderr("Use --yes")
	l.Run("vault", "ls").AssertOK().AssertStdoutEquals("personal")
}

func TestALeftoverTemporaryFileThatCannotBeRemovedIsAWarningOnly(t *testing.T) {
	for _, tt := range []struct {
		name string
		args []string
		want string
	}{
		{"rm", []string{"vault", "rm", "personal", "--yes"}, ""},
		{"rename", []string{"vault", "rename", "personal", "renamed"}, "renamed"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			l := newLab(t)
			l.addVault("personal", "a password")
			// os.Remove refuses a directory that is not empty.
			stale := l.VaultPath("personal") + ".1234.tmp"
			if err := os.Mkdir(stale, 0700); err != nil {
				t.Fatalf("failed to create the directory: %s", err)
			}
			if err := os.WriteFile(filepath.Join(stale, "child"), []byte("x"), 0600); err != nil {
				t.Fatalf("failed to write into the directory: %s", err)
			}

			l.Run(tt.args...).
				AssertOK().
				AssertStderr("failed to remove temporary files for vault personal")

			l.Run("vault", "ls").AssertOK().AssertStdoutEquals(tt.want)
		})
	}
}

func TestReadingTakesAPrefixAndChangingTakesTheWholeName(t *testing.T) {
	l := newLab(t)
	pwFile := l.seedVault("personal", "a password", "a key\na value\n")

	l.Run("search", "-v", "pers", "-p", pwFile, "a key").AssertOK().AssertStdout("a value")
	l.Run("export", "-v", "pers", "-p", pwFile).
		AssertOK().
		AssertStdoutExactly("a key\na value\n")

	newPw := l.PasswordFile("new.pw", "a different password")
	for _, args := range [][]string{
		{"vault", "change-password", "pers", "-p", pwFile, "-n", newPw},
		{"vault", "rename", "pers", "renamed"},
		{"vault", "rm", "pers"},
	} {
		l.RunStdin("y\n", args...).
			AssertFailed().
			AssertStderr(`Did you mean "personal"`)
	}

	l.Run("vault", "ls").AssertOK().AssertStdoutEquals("personal")
	l.Run("export", "-v", "personal", "-p", pwFile).
		AssertOK().
		AssertStdoutExactly("a key\na value\n")
}

func TestDeleteReportsAMissingVault(t *testing.T) {
	l := newLab(t)

	l.RunStdin("y\n", "vault", "rm", "absent").
		AssertFailed().
		AssertStderr("not found")
}

// An exact name wins; otherwise a prefix must fit exactly one vault. Choosing
// between several could read or write a vault the user did not mean.
func TestAnAmbiguousPrefixIsRefused(t *testing.T) {
	l := newLab(t)
	l.seedVault("alpha", "a password", "alpha key\nalpha value\n")
	l.seedVault("alphabet", "a password", "alphabet key\nalphabet value\n")
	pwFile := l.PasswordFile("alpha.pw", "a password")
	l.editorAppends("added key\nadded value\n")

	for _, args := range [][]string{
		{"search", "-v", "alph", "-p", pwFile, "key"},
		{"export", "-v", "alph", "-p", pwFile},
		{"add", "-v", "alph", "-p", pwFile},
		{"edit", "-v", "alph", "-p", pwFile},
	} {
		l.Run(args...).
			AssertFailed().
			AssertStderr(`"alph" begins the name of 2 vaults: alpha, alphabet`).
			AssertStderr("Use the whole name").
			AssertNoOutput("alpha value").
			AssertNoOutput("alphabet value")
	}

	l.RunStdin("y\n", "vault", "rm", "alph").
		AssertFailed().
		AssertStderr(`Did you mean "alpha"?`)

	l.Run("export", "-v", "alpha", "-p", pwFile).
		AssertOK().
		AssertNoOutput("begins the name of").
		AssertStdoutExactly("alpha key\nalpha value\n")
	l.Run("add", "-v", "alphab", "-p", pwFile).
		AssertOK().
		AssertStderr("added to vault alphabet\n")
}

func TestAnExactNameIsReachableByEveryCommand(t *testing.T) {
	l := newLab(t)
	workPw := l.seedVault("work", "a password", "k\nwork-value\n")
	l.seedVault("work-archive", "a password", "k\narchive-value\n")

	newPw := l.PasswordFile("new.pw", "a different password")
	l.Run("vault", "change-password", "work", "-p", workPw, "-n", newPw).
		AssertOK().
		AssertStderr("Changed password of vault work")

	l.Run("vault", "rename", "work", "current").AssertOK()
	l.Run("vault", "ls").AssertOK().AssertStdoutEquals("current\nwork-archive")

	l.Run("vault", "rm", "work-archive", "--yes").AssertOK()
	l.Run("vault", "ls").AssertOK().AssertStdoutEquals("current")
	l.Run("export", "-v", "current", "-p", newPw).
		AssertOK().
		AssertStdoutExactly("k\nwork-value\n")
}

func TestVaultNamesAreCaseSensitive(t *testing.T) {
	l := newLab(t)
	l.seedVault("Personal", "a password", "upper key\nupper value\n")
	l.seedVault("personal", "a password", "lower key\nlower value\n")

	l.Run("vault", "ls").AssertOK().AssertStdoutEquals("Personal\npersonal")
	pwFile := l.PasswordFile("Personal.pw", "a password")
	l.Run("export", "-v", "Personal", "-p", pwFile).
		AssertOK().
		AssertStdout("upper value").
		AssertNoOutput("lower value")
}

func TestTheFirstRunSaysThereAreNoVaults(t *testing.T) {
	l := newLab(t)
	pwFile := l.PasswordFile("pw", "a password")

	for _, args := range [][]string{
		{"add", "-p", pwFile},
		{"edit", "-p", pwFile},
		{"search", "-p", pwFile, "anything"},
		{"export", "-p", pwFile},
		{"vault", "default"},
	} {
		l.Run(args...).
			AssertFailed().
			AssertStderr("no vaults found in " + l.VaultDir()).
			AssertStderr("mrs vault add")
	}
}

func TestVersionIsReported(t *testing.T) {
	l := newLab(t)

	l.Run("--version").AssertOK().AssertStdout("mrs version")

	// Cobra would give --version the shorthand -v, which is --vault on the
	// commands under mrs.
	l.Run("-v").AssertFailed().AssertStderr("unknown shorthand flag")
	l.Run("help").AssertOK().AssertNoOutput("-v, --version")
}

func TestCompletionOffersVaultNames(t *testing.T) {
	l := newLab(t)
	l.addVault("work", "a password")
	l.addVault("work-archive", "a password")
	l.addVault("personal", "a password")

	for _, args := range [][]string{
		{"__complete", "vault", "rm", ""},
		{"__complete", "vault", "change-password", ""},
		{"__complete", "vault", "rename", ""},
		{"__complete", "edit", "-v", ""},
		{"__complete", "export", "-v", ""},
	} {
		l.Run(args...).
			AssertOK().
			AssertStdout("personal\nwork\nwork-archive").
			AssertStderr("ShellCompDirectiveNoFileComp")
	}

	l.Run("__complete", "vault", "rm", "work").
		AssertOK().
		AssertStdout("work\nwork-archive").
		AssertNoOutput("personal")

	// After an operand too.
	l.Run("__complete", "search", "aws", "-v", "work").
		AssertOK().
		AssertStdout("work\nwork-archive")

	// Operands that name a vault that does not exist yet offer nothing.
	for _, args := range [][]string{
		{"__complete", "vault", "add", ""},
		{"__complete", "vault", "rename", "work", ""},
	} {
		l.Run(args...).
			AssertOK().
			AssertNoOutput("personal").
			AssertStderr("ShellCompDirectiveNoFileComp")
	}

	// The shell completes paths for a password file.
	l.Run("__complete", "search", "-p", "").
		AssertOK().
		AssertStderr("ShellCompDirectiveDefault")
}

func TestCompletionDoesNotWarnAboutAVaultItCannotRead(t *testing.T) {
	l := newLab(t)
	l.addVault("personal", "a password")
	broken := filepath.Join(l.VaultDir(), "broken."+strings.Repeat("B", 32))
	if err := os.Mkdir(broken, 0700); err != nil {
		t.Fatalf("failed to create the directory: %s", err)
	}
	if err := os.WriteFile(filepath.Join(l.VaultDir(), "notavault.txt"), []byte("x"), 0600); err != nil {
		t.Fatalf("failed to write the stray file: %s", err)
	}

	// A warning would land in the line being typed. The unreadable vault is
	// still offered, because rm and rename can reach it.
	l.Run("__complete", "vault", "rm", "").
		AssertOK().
		AssertStdout("broken\npersonal").
		AssertNoOutput("Warning")
	l.Run("__complete", "edit", "-v", "").
		AssertOK().
		AssertNoOutput("Warning")

	l.Run("vault", "ls").
		AssertOK().
		AssertStderr("vault broken cannot be read").
		AssertStderr("notavault.txt")
}

func TestTooManyOperandsSayHowManyArrived(t *testing.T) {
	l := newLab(t)

	// Listing the arguments shows a name that the shell split on a space.
	l.Run("vault", "add", "my", "vault").
		AssertUsageError().
		AssertStderr("requires a name for the new vault, but got 2 arguments: \"my\" \"vault\"")
	l.Run("vault", "rename", "a", "b", "c").
		AssertUsageError().
		AssertStderr("but got 3 arguments")
	l.Run("vault", "rm", "a", "b").
		AssertUsageError().
		AssertStderr("but got 2 arguments")

	l.Run("vault", "add").
		AssertUsageError().
		AssertStderr("mrs vault add requires a name for the new vault").
		AssertNoOutput("arguments")
}

func TestADirectoryWhereAVaultShouldBeIsStillAVault(t *testing.T) {
	l := newLab(t)
	pwFile := l.addVault("personal", "a password")

	broken := filepath.Join(l.VaultDir(), "broken."+strings.Repeat("B", 32))
	if err := os.Mkdir(broken, 0700); err != nil {
		t.Fatalf("failed to create the directory: %s", err)
	}

	l.Run("vault", "ls").
		AssertOK().
		AssertStdoutEquals("broken\npersonal").
		AssertStderr("vault broken cannot be read: a vault is a file, and this is a directory")

	l.Run("export", "-v", "personal", "-p", pwFile).AssertOK()

	l.Run("vault", "add", "broken", "-p", pwFile).
		AssertFailed().
		AssertStderr("already exists")

	l.Run("export", "-v", "broken", "-p", pwFile).AssertFailed()

	l.Run("vault", "rm", "broken", "--yes").AssertOK()
	l.Run("vault", "ls").AssertOK().AssertStdoutEquals("personal")
}
