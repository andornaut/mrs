package vault

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/andornaut/mrs/internal/config"
)

// testSalt has the shape of a salt from crypto.Salt: 32 base64url characters.
const testSalt = "12345678901234567890123456789012"

// givenPassword stands in for the prompt Add asks its password through.
func givenPassword(p string) func() ([]byte, error) {
	return func() ([]byte, error) { return []byte(p), nil }
}

// newVaultDir points mrs at an empty vault directory and returns it.
func newVaultDir(t *testing.T) string {
	t.Helper()
	t.Setenv("MRS_HOME", t.TempDir())
	dir, err := config.GetVaultDir()
	if err != nil {
		t.Fatalf("failed to get vault dir: %v", err)
	}
	return dir
}

// writeFile writes a file holding arbitrary bytes, which will do for a vault
// because no test here decrypts one.
func writeFile(t *testing.T, dir, name string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, name), []byte("contents"), 0600); err != nil {
		t.Fatalf("failed to write %s: %v", name, err)
	}
}

func entriesIn(t *testing.T, dir string) []string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("failed to read %s: %v", dir, err)
	}
	names := make([]string, 0, len(entries))
	for _, e := range entries {
		names = append(names, e.Name())
	}
	return names
}

func TestDeleteLeavesTheLockFileAndFilesMrsDoesNotOwn(t *testing.T) {
	dir := newVaultDir(t)
	for _, name := range []string{
		"test." + testSalt,
		"test." + testSalt + ".1234.tmp",
		"test.lock",
		// Not mrs's file: a backup an earlier release wrote, and a stray one.
		"test." + testSalt + ".bak",
		"notes.txt",
	} {
		writeFile(t, dir, name)
	}

	v, err := Exact("test")
	if err != nil {
		t.Fatalf("Exact() failed: %v", err)
	}
	if err = Delete(v); err != nil {
		t.Fatalf("Delete() failed: %v", err)
	}

	// The lock file stays, as after every other command.
	want := []string{"notes.txt", "test." + testSalt + ".bak", "test.lock"}
	if got := entriesIn(t, dir); !slices.Equal(got, want) {
		t.Errorf("after delete got %v, want %v", got, want)
	}
}

// Without the target name's lock, two processes could each find a name free and
// leave two vault files carrying it.
func TestAddAndRenameDoNotBreakANameLock(t *testing.T) {
	dir := newVaultDir(t)
	writeFile(t, dir, "src."+testSalt)

	held, err := Vault(filepath.Join(dir, "dst")).Lock()
	if err != nil {
		t.Fatalf("failed to hold the target name's lock: %v", err)
	}
	defer held()

	src, err := Exact("src")
	if err != nil {
		t.Fatalf("Exact() failed: %v", err)
	}
	if err = Rename("dst", src); !errors.Is(err, errLockHeld) {
		t.Errorf("expected Rename() to be refused by the held lock, got %v", err)
	}
	// The lock comes first, so a refused claim never prompts.
	refusePrompt := func() ([]byte, error) {
		t.Error("password asked for while the name's lock is held")
		return []byte("a password"), nil
	}
	if _, err = Add(nil, "dst", refusePrompt); !errors.Is(err, errLockHeld) {
		t.Errorf("expected Add() to be refused by the held lock, got %v", err)
	}
	for _, name := range entriesIn(t, dir) {
		if strings.HasPrefix(name, "dst.") && name != "dst.lock" {
			t.Errorf("expected no vault file under the locked name, found %q", name)
		}
	}
	if _, statErr := os.Stat(filepath.Join(dir, "src."+testSalt)); statErr != nil {
		t.Errorf("expected the source vault to be untouched, stat err = %v", statErr)
	}
}

// Byte order would put every uppercase name ahead of every lowercase one, and
// "_under" between "Banana" and "mango".
func TestAllSortsNamesIgnoringCase(t *testing.T) {
	dir := newVaultDir(t)
	for _, name := range []string{"zebra", "Apple", "mango", "_under", "Banana", "App"} {
		writeFile(t, dir, name+"."+testSalt)
	}

	vs, err := All()
	if err != nil {
		t.Fatalf("All() failed: %v", err)
	}
	want := []string{"_under", "App", "Apple", "Banana", "mango", "zebra"}
	if got := names(vs); !slices.Equal(got, want) {
		t.Errorf("expected %v, got %v", want, got)
	}
}

// The target may be on a drive that is not mounted. The vault is listed and holds
// its name; only reading it fails.
func TestADanglingVaultSymlinkIsAVaultLikeAnyOther(t *testing.T) {
	dir := newVaultDir(t)
	writeFile(t, dir, "here."+testSalt)
	if err := os.Symlink(filepath.Join(dir, "not-mounted"), filepath.Join(dir, "away."+testSalt)); err != nil {
		t.Fatalf("failed to create the dangling symlink: %v", err)
	}

	vs, err := All()
	if err != nil {
		t.Fatalf("All() failed: %v", err)
	}
	if got := names(vs); len(got) != 2 || got[0] != "away" || got[1] != "here" {
		t.Errorf("expected both vaults to be listed, got %v", got)
	}
	// So that delete and rename can reach it.
	if _, exactErr := Exact("away"); exactErr != nil {
		t.Errorf("expected Exact() to find the dangling vault, got %v", exactErr)
	}

	if err := requireFreeName("away"); err == nil || !strings.Contains(err.Error(), "already exists") {
		t.Errorf("requireFreeName() = %v, want the dangling vault to hold its name", err)
	}
	if _, err := Add(nil, "away", givenPassword("a password")); err == nil {
		t.Error("expected Add() to refuse a name a dangling vault holds")
	}
	if err := Rename("away", Vault(filepath.Join(dir, "here."+testSalt))); err == nil {
		t.Error("expected Rename() to refuse a name a dangling vault holds")
	}
}

// The name of a deleted vault must be free again, though its lock file stays.
func TestRequireFreeNameIgnoresTheFilesBesideAVault(t *testing.T) {
	dir := newVaultDir(t)
	for _, name := range []string{
		"gone.lock",
		"gone." + testSalt + ".bak",
		"gone." + testSalt + ".1234.tmp",
	} {
		writeFile(t, dir, name)
	}

	if err := requireFreeName("gone"); err != nil {
		t.Errorf("expected a name with only a vault's companion files left behind to be free, got %v", err)
	}
}

func TestAtPathNamesAVaultOutsideTheVaultDirectory(t *testing.T) {
	newVaultDir(t)
	elsewhere := t.TempDir()
	writeFile(t, elsewhere, "work."+testSalt)

	v, err := AtPath(filepath.Join(elsewhere, "work."+testSalt))
	if err != nil {
		t.Fatalf("AtPath() failed: %v", err)
	}
	if got := v.Path(); got != filepath.Join(elsewhere, "work."+testSalt) {
		t.Errorf("expected the vault at the given path, got %q", got)
	}
	if v.Name() != "work" || v.salt() != testSalt {
		t.Errorf("expected name %q and salt %q, got %q and %q", "work", testSalt, v.Name(), v.salt())
	}

	// A relative path is resolved to the absolute one.
	t.Chdir(elsewhere)
	rel, err := AtPath("work." + testSalt)
	if err != nil {
		t.Fatalf("AtPath() failed for a relative path: %v", err)
	}
	if rel != v {
		t.Errorf("expected %q for the relative path, got %q", v, rel)
	}
}

// The filename is checked before the file, so that a path that could never name a
// vault is not reported as missing.
func TestAtPathRefusesAPathThatIsNotAVaultFile(t *testing.T) {
	newVaultDir(t)
	dir := t.TempDir()
	writeFile(t, dir, "notes.txt")

	for _, name := range []string{"notes.txt", "work", "work.short", "never-written"} {
		_, err := AtPath(filepath.Join(dir, name))
		if err == nil {
			t.Errorf("expected %q to be refused as a vault file", name)
			continue
		}
		if !strings.Contains(err.Error(), "<name>.<salt>") {
			t.Errorf("expected the error for %q to say what a vault file is named, got %v", name, err)
		}
	}
}

func TestAtPathRefusesAVaultItCannotRead(t *testing.T) {
	newVaultDir(t)
	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, "dir."+testSalt), 0700); err != nil {
		t.Fatalf("failed to create the directory: %v", err)
	}
	if err := os.Symlink(filepath.Join(dir, "not-mounted"), filepath.Join(dir, "away."+testSalt)); err != nil {
		t.Fatalf("failed to create the dangling symlink: %v", err)
	}

	for name, want := range map[string]string{
		"gone." + testSalt: "not found",
		"dir." + testSalt:  "a vault is a file",
		"away." + testSalt: "symlink",
	} {
		_, err := AtPath(filepath.Join(dir, name))
		if err == nil {
			t.Errorf("expected %q to be refused", name)
			continue
		}
		if !strings.Contains(err.Error(), want) {
			t.Errorf("expected the error for %q to mention %q, got %v", name, want, err)
		}
	}
}

// The name is checked again once its lock is held, or two files could carry one
// name.
func TestANameTakenBeforeTheLockIsHeldIsRefused(t *testing.T) {
	dir := newVaultDir(t)
	nameLocked = func(name string) { writeFile(t, dir, name+"."+testSalt) }
	t.Cleanup(func() { nameLocked = func(string) {} })

	asked := false
	_, err := Add(nil, "work", func() ([]byte, error) {
		asked = true
		return []byte("a password"), nil
	})
	if err == nil || !strings.Contains(err.Error(), "already exists") {
		t.Fatalf("Add() error = %v, want a refusal naming the vault as existing", err)
	}
	if asked {
		t.Error("Add() asked for a password for a name it could not claim")
	}
	if got, want := entriesIn(t, dir), []string{"work." + testSalt, "work.lock"}; !slices.Equal(got, want) {
		t.Errorf("vault directory = %v, want %v", got, want)
	}
}

// On a case-insensitive filesystem, names that differ only in case share a lock
// file, so such a rename must not be refused over the lock its own caller holds.
// On a case-sensitive one, a symlink joins the two lock files instead.
func TestRenamingToANameThatSharesTheSourcesLockSucceeds(t *testing.T) {
	dir := newVaultDir(t)
	uv, err := Add(nil, "Work", givenPassword("a password"))
	if err != nil {
		t.Fatalf("Add() error: %v", err)
	}
	unlock, err := uv.Lock()
	if err != nil {
		t.Fatalf("Lock() error: %v", err)
	}
	defer unlock()
	if _, err := os.Stat(filepath.Join(dir, "work.lock")); err != nil {
		if err := os.Symlink("Work.lock", filepath.Join(dir, "work.lock")); err != nil {
			t.Fatal(err)
		}
	}

	if err := Rename("work", uv.Vault); err != nil {
		t.Fatalf("Rename() error: %v", err)
	}
	if _, err := Exact("work"); err != nil {
		t.Errorf("Exact(\"work\") after the rename: %v", err)
	}
}

// The command that fails was given no vault name of its own.
func TestAnInvalidDefaultVaultNameNamesTheVariable(t *testing.T) {
	newVaultDir(t)
	t.Setenv("MRS_DEFAULT_VAULT_NAME", "my vault")
	if _, err := Named(""); err == nil || !strings.HasPrefix(err.Error(), "$MRS_DEFAULT_VAULT_NAME: ") {
		t.Errorf("Named(\"\") error = %v, want it to name $MRS_DEFAULT_VAULT_NAME", err)
	}
}

func TestANameThatTwoFilesCarryIsRefused(t *testing.T) {
	dir := newVaultDir(t)
	first, second := "work."+testSalt, "work."+strings.Repeat("a", len(testSalt))
	writeFile(t, dir, first)
	writeFile(t, dir, second)
	t.Setenv("MRS_DEFAULT_VAULT_NAME", "work")

	for _, tt := range []struct {
		name string
		find func() (Vault, error)
	}{
		{"Exact", func() (Vault, error) { return Exact("work") }},
		{"Named", func() (Vault, error) { return Named("work") }},
		{"Prefix", func() (Vault, error) { return Named("wor") }},
		{"Default", Default},
	} {
		t.Run(tt.name, func(t *testing.T) {
			v, err := tt.find()
			if err == nil {
				t.Fatalf("got %s, want an error", v.Path())
			}
			for _, name := range []string{first, second} {
				if want := filepath.Join(dir, name); !strings.Contains(err.Error(), want) {
					t.Errorf("error = %v, want it to name %s", err, want)
				}
			}
		})
	}
	if err := requireFreeName("work"); err == nil || !strings.Contains(err.Error(), "already exists") {
		t.Errorf("requireFreeName() = %v, want a refusal", err)
	}
}
