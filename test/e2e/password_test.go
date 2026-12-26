package e2e

import (
	"strings"
	"testing"
)

// An import is sorted by key, with one blank line between secrets. Indentation, a
// trailing space, a leading "#" and a null byte are kept.
func TestAnImportIsStoredAsASaveWritesIt(t *testing.T) {
	l := newLab(t)
	pwFile := l.seedVault("work", "a password",
		"\n\nzebra\r\n  indented value  \n#not a comment\nbefore\x00after\n \n\nalpha\nalpha value\n") //nolint:dupword // a fixture is a key line then its value line; the repeat is the data
	want := "alpha\nalpha value\n\nzebra\n  indented value  \n#not a comment\nbefore\x00after\n" //nolint:dupword // a fixture is a key line then its value line; the repeat is the data

	l.Run("export", "-v", "work", "-p", pwFile).
		AssertOK().
		AssertStdoutExactly(want)

	l.Run("edit", "-v", "work", "-p", pwFile).
		AssertOK().
		AssertStderr("No changes to vault work")
}

func TestExportLeavesTheVaultUntouched(t *testing.T) {
	l := newLab(t)
	pwFile := l.seedVault("work", "a password", "a key\na value\n")
	before := readFile(t, l.VaultPath("work"))

	l.Run("export", "-v", "work", "-p", pwFile).AssertOK()

	if after := readFile(t, l.VaultPath("work")); after != before {
		t.Fatal("expected an export to leave the vault file unchanged")
	}
}

func TestExportNeedsAPasswordItCanRead(t *testing.T) {
	l := newLab(t)
	l.seedVault("work", "a password", "a key\nthe-secret-value\n")

	// Nothing but secrets may reach stdout, which `mrs export > secrets`
	// redirects.
	r := l.RunStdin("a password\n", "export", "-v", "work").
		AssertFailed().
		AssertStderr("stdin is not a terminal").
		AssertStderr("--password-file")

	if r.Stdout != "" {
		t.Fatalf("expected nothing on stdout, got %q", r.Stdout)
	}
}

func TestImportRefusesSecretsThatCannotBeReadBack(t *testing.T) {
	l := newLab(t)
	pwFile := l.PasswordFile("pw", "a password")
	// Stored unchecked, a line beyond the limit would make a vault that only
	// export can read.
	huge := l.WriteFile("huge.txt", "huge\n"+strings.Repeat("x", 17*1024*1024)+"\n")

	l.Run("vault", "add", "big", "-p", pwFile, "-i", huge).
		AssertFailed().
		AssertStderr("longer than the 16 MiB limit")

	l.Run("vault", "ls").AssertOK().AssertStdoutEquals("")
}

func TestChangePasswordSwapsTheOldPasswordForTheNew(t *testing.T) {
	l := newLab(t)
	oldPw := l.seedVault("work", "a password", "a key\nthe-secret-value\n")
	newPw := l.PasswordFile("new.pw", "a different password")

	l.Run("vault", "change-password", "work", "-p", oldPw, "-n", newPw).
		AssertOK().
		AssertStderr("Changed password of vault work")

	l.Run("export", "-v", "work", "-p", newPw).
		AssertOK().
		AssertStdout("the-secret-value")
	l.Run("export", "-v", "work", "-p", oldPw).
		AssertFailed().
		AssertStderr("failed to decrypt")
}

func TestChangePasswordRejectsAWrongCurrentPassword(t *testing.T) {
	l := newLab(t)
	pwFile := l.seedVault("work", "a password", "a key\nthe-secret-value\n")
	wrong := l.PasswordFile("wrong.pw", "not the password")
	newPw := l.PasswordFile("new.pw", "a different password")

	l.Run("vault", "change-password", "work", "-p", wrong, "-n", newPw).
		AssertFailed().
		AssertStderr("failed to decrypt")

	l.Run("export", "-v", "work", "-p", pwFile).
		AssertOK().
		AssertStdout("the-secret-value")
}

func TestChangePasswordRejectsAWeakNewPassword(t *testing.T) {
	l := newLab(t)
	pwFile := l.seedVault("work", "a password", "a key\nthe-secret-value\n")
	short := l.PasswordFile("short.pw", "short")

	l.Run("vault", "change-password", "work", "-p", pwFile, "-n", short).
		AssertFailed().
		AssertStderr("at least 8 characters")

	l.Run("export", "-v", "work", "-p", pwFile).
		AssertOK().
		AssertStdout("the-secret-value")
}

// Nobody should type a password for a change that cannot succeed. stdin is a
// pipe, so asking first would fail with "stdin is not a terminal" instead.
func TestTheNewPasswordFileIsReadBeforeTheCurrentPasswordIsAskedFor(t *testing.T) {
	l := newLab(t)
	l.seedVault("work", "a password", "a key\nthe-secret-value\n")

	l.RunStdin("a password\n", "vault", "change-password", "work", "-n", l.UserHome+"/nosuch.pw").
		AssertFailed().
		AssertStderr("could not read from password file").
		AssertNoOutput("stdin is not a terminal")
}
