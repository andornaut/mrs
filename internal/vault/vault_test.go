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

// testSalt stands in for the salt crypto.Salt() generates: 32 characters of
// base64url, which is the shape a vault filename must carry.
const testSalt = "12345678901234567890123456789012"

// givenPassword stands in for the prompt Create asks its password through.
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

// writeFile writes a file into the vault directory. Nothing here decrypts, so
// a vault's ciphertext is stood in for by arbitrary bytes.
func writeFile(t *testing.T, dir, name string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, name), []byte("contents"), 0600); err != nil {
		t.Fatalf("failed to write %s: %v", name, err)
	}
}

// entriesIn returns the names of the files in a directory.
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

func TestFindVaultsIgnoresEverythingThatIsNotAVault(t *testing.T) {
	dir := newVaultDir(t)
	writeFile(t, dir, "test."+testSalt)
	// A vault's own companion files, and files that other programs leave in a
	// data directory. None of them names a vault.
	for _, name := range []string{
		"test.lock",
		"test." + testSalt + ".bak",
		"test." + testSalt + ".1234.tmp",
		".DS_Store",
		".test.swp",
		"notes.txt.orig",
		"README.md",
	} {
		writeFile(t, dir, name)
	}

	vaults, err := All()
	if err != nil {
		t.Fatalf("All() failed: %v", err)
	}
	if len(vaults) != 1 || vaults[0].Name() != "test" {
		t.Errorf("expected only the vault named test, got %v", names(vaults))
	}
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

	// The lock file is left in place, as by every other command, and is
	// harmless because it is re-lockable once no process holds it. Delete
	// removes the vault and the temporary files of an interrupted write, and
	// nothing else: a file mrs did not write is not mrs's to remove.
	want := []string{"notes.txt", "test." + testSalt + ".bak", "test.lock"}
	if got := entriesIn(t, dir); !slices.Equal(got, want) {
		t.Errorf("after delete got %v, want %v", got, want)
	}
}

// A name lock is never broken, because breaking one deletes the lock file and
// two processes that each broke it would go on to lock two different files.
// Nothing that claims a name may be forced past another claim on it. A rename
// takes the target name's lock before asking whether the name is free: without
// it, a create or another rename could claim the name between the answer and
// the rename, leaving two vault files carrying it.
func TestCreateAndRenameDoNotBreakANameLock(t *testing.T) {
	dir := newVaultDir(t)
	writeFile(t, dir, "src."+testSalt)

	held, err := Vault(filepath.Join(dir, "dst")).exclusiveLock()
	if err != nil {
		t.Fatalf("failed to hold the target name's lock: %v", err)
	}
	defer held()

	src, err := Exact("src")
	if err != nil {
		t.Fatalf("Exact() failed: %v", err)
	}
	if err = Rename("dst", false, src); !errors.Is(err, errLockHeld) {
		t.Errorf("expected Rename() to be refused by the held lock, got %v", err)
	}
	// The password must not be asked for while the name's lock is held: the
	// claim comes first, so a refused claim never prompts.
	refusePrompt := func() ([]byte, error) {
		t.Error("password asked for while the name's lock is held")
		return []byte("a password"), nil
	}
	if _, err = Create(nil, false, "dst", refusePrompt); !errors.Is(err, errLockHeld) {
		t.Errorf("expected Create() to be refused by the held lock, got %v", err)
	}
	// Neither may have left a file under the locked name.
	for _, name := range entriesIn(t, dir) {
		if strings.HasPrefix(name, "dst.") && name != "dst.lock" {
			t.Errorf("expected no vault file under the locked name, found %q", name)
		}
	}
	// And the source must be left alone, so that a refused rename changes nothing.
	if _, statErr := os.Stat(filepath.Join(dir, "src."+testSalt)); statErr != nil {
		t.Errorf("expected the source vault to be untouched, stat err = %v", statErr)
	}
}

// Vaults are listed sorted by name ignoring case, as secrets are sorted by key.
// Filename order would put every uppercase name ahead of every lowercase one,
// and "_under" between "Banana" and "mango".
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

// A vault whose file is a symlink to a target that is not there - a drive that
// is not mounted, a store moved elsewhere - is a vault like any other. It is
// listed and it holds its name; only the commands that have to read it fail,
// as they do for a vault at a key derivation mrs no longer supports.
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
	// Naming it resolves, so that delete and rename can reach it.
	if _, exactErr := Exact("away"); exactErr != nil {
		t.Errorf("expected Exact() to find the dangling vault, got %v", exactErr)
	}

	taken, err := nameTaken("away")
	if err != nil {
		t.Fatalf("nameTaken() failed: %v", err)
	}
	if !taken {
		t.Error("expected the dangling vault to hold its name")
	}
	if _, err := Create(nil, false, "away", givenPassword("a password")); err == nil {
		t.Error("expected Create() to refuse a name a dangling vault holds")
	}
	if err := Rename("away", false, Vault(filepath.Join(dir, "here."+testSalt))); err == nil {
		t.Error("expected Rename() to refuse a name a dangling vault holds")
	}
}

// nameTaken asks of the filename, so the files that live alongside a vault never
// make its name look taken. A name whose vault was deleted has to be free
// again, and delete leaves the lock file behind.
func TestNameTakenIgnoresTheFilesBesideAVault(t *testing.T) {
	dir := newVaultDir(t)
	for _, name := range []string{
		"gone.lock",
		"gone." + testSalt + ".bak",
		"gone." + testSalt + ".1234.tmp",
	} {
		writeFile(t, dir, name)
	}

	taken, err := nameTaken("gone")
	if err != nil {
		t.Fatalf("nameTaken() failed: %v", err)
	}
	if taken {
		t.Error("expected a name with only a vault's companion files left behind to be free")
	}
}

// A vault named by path is one mrs never looked for: it is read where the user
// said it is, outside the vault directory altogether.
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
	// The name and the salt still come from the filename, because the key is
	// derived from the salt and there is nowhere else to read it from.
	if v.Name() != "work" || v.Salt() != testSalt {
		t.Errorf("expected name %q and salt %q, got %q and %q", "work", testSalt, v.Name(), v.Salt())
	}

	// A relative path names the same vault, and is resolved to the absolute one
	// the lock file, the backup and an atomic write are named after.
	t.Chdir(elsewhere)
	rel, err := AtPath("work." + testSalt)
	if err != nil {
		t.Fatalf("AtPath() failed for a relative path: %v", err)
	}
	if rel != v {
		t.Errorf("expected %q for the relative path, got %q", v, rel)
	}
}

// The filename is answered before the file is looked for, so that a path that
// could not name a vault whatever is on disk is not reported as one that is
// missing.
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

// A path shaped like a vault but holding no readable vault fails as the vault
// it was meant to be, naming the reason.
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

// The check made once the name's lock is held is the one that decides: a vault
// that took the name between the first check and the lock must refuse the
// claim, or two files would carry one name.
func TestANameTakenBeforeTheLockIsHeldIsRefused(t *testing.T) {
	dir := newVaultDir(t)
	nameLocked = func(name string) { writeFile(t, dir, name+"."+testSalt) }
	t.Cleanup(func() { nameLocked = func(string) {} })

	asked := false
	_, err := Create(nil, false, "work", func() ([]byte, error) {
		asked = true
		return []byte("a password"), nil
	})
	if err == nil || !strings.Contains(err.Error(), "already exists") {
		t.Fatalf("Create() error = %v, want a refusal naming the vault as existing", err)
	}
	if asked {
		t.Error("Create() asked for a password for a name it could not claim")
	}
	if got, want := entriesIn(t, dir), []string{"work." + testSalt, "work.lock"}; !slices.Equal(got, want) {
		t.Errorf("vault directory = %v, want %v", got, want)
	}
}

// A new password is asked for only once the current one has decrypted the
// vault, so that a mistyped current password costs no further typing.
func TestChangePasswordChecksTheCurrentPasswordFirst(t *testing.T) {
	newVaultDir(t)
	uv, err := Create([]byte("a key\na value\n"), false, "work", givenPassword("a password"))
	if err != nil {
		t.Fatalf("Create() error: %v", err)
	}

	asked := false
	_, err = ChangePassword([]byte("wrong password"), func() ([]byte, error) {
		asked = true
		return []byte("a new password"), nil
	}, uv.Vault)
	if err == nil {
		t.Fatal("ChangePassword() with a wrong current password succeeded")
	}
	if asked {
		t.Error("ChangePassword() asked for a new password before checking the current one")
	}
}

// On a case-insensitive filesystem a name that differs from another only in
// case has the same lock file. Renaming a vault to such a name must not refuse
// itself as locked by another process over the lock its caller holds. On a
// case-sensitive filesystem that is stood in for by a symlink joining the two
// lock files.
func TestRenamingToANameThatSharesTheSourcesLockSucceeds(t *testing.T) {
	dir := newVaultDir(t)
	uv, err := Create(nil, false, "Work", givenPassword("a password"))
	if err != nil {
		t.Fatalf("Create() error: %v", err)
	}
	unlock, err := uv.ExclusiveLockRepair(false)
	if err != nil {
		t.Fatalf("ExclusiveLockRepair() error: %v", err)
	}
	defer unlock()
	if _, err := os.Stat(filepath.Join(dir, "work.lock")); err != nil {
		if err := os.Symlink("Work.lock", filepath.Join(dir, "work.lock")); err != nil {
			t.Fatal(err)
		}
	}

	if err := Rename("work", false, uv.Vault); err != nil {
		t.Fatalf("Rename() error: %v", err)
	}
	if _, err := Exact("work"); err != nil {
		t.Errorf("Exact(\"work\") after the rename: %v", err)
	}
}

// An invalid $MRS_DEFAULT_VAULT_NAME is reported as the variable's, since the
// command that fails was given no vault name of its own.
func TestAnInvalidDefaultVaultNameNamesTheVariable(t *testing.T) {
	newVaultDir(t)
	t.Setenv("MRS_DEFAULT_VAULT_NAME", "my vault")
	if _, err := Named(""); err == nil || !strings.HasPrefix(err.Error(), "$MRS_DEFAULT_VAULT_NAME: ") {
		t.Errorf("Named(\"\") error = %v, want it to name $MRS_DEFAULT_VAULT_NAME", err)
	}
}
