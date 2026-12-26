package e2e

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// requireUnprivileged skips a test that depends on permission bits, which root
// ignores.
func requireUnprivileged(t *testing.T) {
	t.Helper()
	if os.Geteuid() == 0 {
		t.Skip("running as root, which permission bits do not restrain")
	}
}

func chmod(t *testing.T, p string, mode os.FileMode) {
	t.Helper()
	if err := os.Chmod(p, mode); err != nil {
		t.Fatalf("failed to chmod %s: %s", p, err)
	}
}

func TestAVaultLoosenedByHandIsTightenedWhenItIsSaved(t *testing.T) {
	l := newLab(t)
	pwFile := l.seedVault("personal", "a password", "a key\na value\n")
	path := l.VaultPath("personal")

	// Other modes are tested in internal/fs.
	chmod(t, path, 0644)

	l.editorAppends("\nb key\nb value\n")
	l.Run("edit", "-v", "personal", "-p", pwFile).AssertOK()

	assertFileMode(t, path, 0600)
	l.Run("export", "-v", "personal", "-p", pwFile).
		AssertOK().
		AssertStdoutExactly("a key\na value\n\nb key\nb value\n")
}

func TestAStricterVaultModeIsKept(t *testing.T) {
	l := newLab(t)
	pwFile := l.seedVault("personal", "a password", "a key\na value\n")
	path := l.VaultPath("personal")
	// A save renames over the file, so it works on a read-only one.
	chmod(t, path, 0400)

	l.editorAppends("\nb key\nb value\n")
	l.Run("edit", "-v", "personal", "-p", pwFile).AssertOK()

	assertFileMode(t, path, 0400)
	l.Run("export", "-v", "personal", "-p", pwFile).
		AssertOK().
		AssertStdoutExactly("a key\na value\n\nb key\nb value\n")
}

func TestTheVaultDirectoryIsTightenedWhenItIsLoose(t *testing.T) {
	l := newLab(t)
	l.addVault("personal", "a password")
	// A readable directory shows other users the vaults' names.
	chmod(t, l.VaultDir(), 0755)

	l.Run("vault", "ls").AssertOK().AssertStdoutEquals("personal")

	assertDirMode(t, l.VaultDir(), 0700)
}

func TestAReadOnlyVaultDirectoryFailsTheSaveAndKeepsTheVault(t *testing.T) {
	requireUnprivileged(t)
	l := newLab(t)
	pwFile := l.seedVault("personal", "a password", "a key\nthe-secret-value\n")
	path := l.VaultPath("personal")
	before := readFile(t, path)

	chmod(t, l.VaultDir(), 0500)
	defer chmod(t, l.VaultDir(), 0700)

	l.editorWrites("a key\nreplacement\n")
	r := l.Run("edit", "-v", "personal", "-p", pwFile).
		AssertFailed().
		AssertStderr("vault personal was not saved").
		AssertStderr("permission denied")

	if after := readFile(t, path); before != after {
		t.Fatal("expected a failed save to leave the vault untouched")
	}
	for _, name := range l.Vaults() {
		if strings.HasSuffix(name, ".tmp") {
			t.Errorf("expected no temporary file after a failed save, found %q", name)
		}
	}

	chmod(t, l.VaultDir(), 0700)
	l.Run("export", "-v", "personal", "-p", pwFile).
		AssertOK().
		AssertStdoutExactly("a key\nthe-secret-value\n")

	// What was typed is kept, encrypted, where the error said.
	kept, err := filepath.Glob(filepath.Join(l.Temp, "mrs", "unsaved-*", filepath.Base(path)))
	if err != nil || len(kept) != 1 {
		t.Fatalf("expected 1 file of unsaved changes, got %v (error: %v)", kept, err)
	}
	r.AssertStderr(kept[0])
	assertFileMode(t, kept[0], 0600)
	assertNoPlaintextUnder(t, l.Temp, "replacement")
	l.Run("export", "--file", kept[0], "-p", pwFile).
		AssertOK().
		AssertStdoutExactly("a key\nreplacement\n")
}

func TestAnUnreadableVaultIsReported(t *testing.T) {
	requireUnprivileged(t)
	l := newLab(t)
	pwFile := l.seedVault("personal", "a password", "a key\nthe-secret-value\n")
	path := l.VaultPath("personal")
	chmod(t, path, 0000)
	defer chmod(t, path, 0600)

	// "failed to decrypt" would wrongly point at the password.
	l.Run("export", "-v", "personal", "-p", pwFile).
		AssertFailed().
		AssertStderr("permission denied").
		AssertNoOutput("the-secret-value")
}

func TestAVaultDirectoryThatCannotBeReadIsReportedRatherThanReadAsEmpty(t *testing.T) {
	requireUnprivileged(t)
	l := newLab(t)
	pwFile := l.seedVault("personal", "a password", "a key\na value\n")
	dir := l.VaultDir()

	// "no vaults found" would read as though the vaults were gone.
	chmod(t, dir, 0000)
	t.Cleanup(func() { _ = os.Chmod(dir, 0700) })

	for _, args := range [][]string{
		{"vault", "ls"},
		{"vault", "default"},
		{"export", "-v", "personal", "-p", pwFile},
		{"vault", "rm", "personal", "--yes"},
	} {
		l.Run(args...).
			AssertFailed().
			AssertStderr("could not read the vault directory").
			AssertNoOutput("no vaults found").
			AssertNoOutput("not found")
	}
}
