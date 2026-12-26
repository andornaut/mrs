package e2e

import (
	"os"
	"path/filepath"
	"testing"
)

// outside moves a vault out of the vault directory, renaming it to newName, and
// returns its new path. It keeps the salt, from which the key is derived.
func outside(l *lab, name, newName string) string {
	l.t.Helper()
	dir := filepath.Join(filepath.Dir(l.Home), "elsewhere")
	if err := os.MkdirAll(dir, 0700); err != nil {
		l.t.Fatalf("failed to create %s: %s", dir, err)
	}
	src := l.VaultPath(name)
	p := filepath.Join(dir, newName+"."+filepath.Ext(src)[1:])
	if err := os.Rename(src, p); err != nil {
		l.t.Fatalf("failed to move %s: %s", src, err)
	}
	return p
}

func TestSearchAndExportReadAVaultNamedByPath(t *testing.T) {
	l := newLab(t)
	pwFile := l.seedVault("work", "a password", searchVault)
	p := outside(l, "work", "work")

	l.Run("search", "--file", p, "-p", pwFile, "github").
		AssertOK().
		AssertStdoutExactly("github\nuser: alice\ntoken: abc123\n").
		// By path, because a vault in the vault directory may have the same
		// name.
		AssertStderr("1 secret matched \"github\" in vault " + p)

	l.Run("export", "--file", p, "-p", pwFile).AssertOK().AssertStdout("token: abc123")
}

func TestEditWritesAVaultNamedByPathWhereItIs(t *testing.T) {
	l := newLab(t)
	pwFile := l.seedVault("work", "a password", "github\ntoken: abc123\n")
	p := outside(l, "work", "work")
	l.editorAppends("\naws\nkey: xyz\n")

	l.Run("edit", "--file", p, "-p", pwFile).AssertOK().AssertStderr("Saved changes to vault " + p)

	l.Run("export", "--file", p, "-p", pwFile).AssertOK().AssertStdout("key: xyz")
	if _, err := os.Stat(filepath.Join(filepath.Dir(p), "work.lock")); err != nil {
		t.Errorf("expected a lock file beside the vault, stat err = %s", err)
	}
	// The lock file is left from before the vault was moved out.
	if got := l.Vaults(); len(got) != 1 || got[0] != "work.lock" {
		t.Errorf("expected the vault directory to be left alone, got %v", got)
	}
}

func TestAVaultNamedByPathIsNotLookedForInTheVaultDirectory(t *testing.T) {
	l := newLab(t)
	pwFile := l.seedVault("elsewhere", "a password", "elsewhere\nvalue: outside\n")
	// The same name as the vault in the vault directory, so that a lookup by
	// name would find the wrong one.
	p := outside(l, "elsewhere", "work")
	l.seedVault("work", "a password", "work\nvalue: inside\n")

	l.Run("export", "--file", p, "-p", pwFile).AssertOK().AssertStdoutExactly("elsewhere\nvalue: outside\n")
	l.Run("export", "-v", "work", "-p", pwFile).AssertOK().AssertStdoutExactly("work\nvalue: inside\n")
	l.Run("vault", "ls").AssertOK().AssertStdoutEquals("work")
}

func TestNamingAVaultByNameAndByPathIsAWrongInvocation(t *testing.T) {
	l := newLab(t)
	pwFile := l.seedVault("work", "a password", searchVault)
	p := outside(l, "work", "work")

	for _, args := range [][]string{
		{"add", "--file", p, "-v", "work"},
		{"edit", "--file", p, "-v", "work"},
		{"export", "--file", p, "-v", "work"},
		{"search", "--file", p, "-v", "work", "github"},
	} {
		l.Run(append(args, "-p", pwFile)...).
			AssertUsageError().
			AssertStderr("--vault and --file both name a vault; use one").
			AssertStderr("Usage:")
	}
}

// `--file "$UNSET"` in a script must not fall back to the default vault.
func TestAnEmptyVaultOrFileIsAWrongInvocation(t *testing.T) {
	l := newLab(t)
	pwFile := l.seedVault("work", "a password", searchVault)

	for _, tt := range []struct {
		args []string
		want string
	}{
		{[]string{"export", "--file", ""}, "--file requires a path"},
		{[]string{"export", "-v", ""}, "--vault requires a vault name"},
		{[]string{"edit", "--file", ""}, "--file requires a path"},
		{[]string{"search", "--file", "", "github"}, "--file requires a path"},
	} {
		l.Run(append(tt.args, "-p", pwFile)...).
			AssertUsageError().
			AssertStderr(tt.want).
			AssertNoOutput("abc123")
	}
}
