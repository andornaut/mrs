package e2e

import (
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestAddWritesSecretsToAnEmptyVault(t *testing.T) {
	l := newLab(t)
	pwFile := l.addVault("personal", "a password")
	l.editorWrites("zebra key\nzebra value\n\nalpha key\nalpha value\n")

	l.Run("add", "-v", "personal", "-p", pwFile).
		AssertOK().
		AssertStderr("2 secrets added to vault personal")

	// Sorted by key.
	l.Run("export", "-v", "personal", "-p", pwFile).
		AssertOK().
		AssertStdoutExactly("alpha key\nalpha value\n\nzebra key\nzebra value\n")
}

func TestAddKeepsTheExistingSecrets(t *testing.T) {
	l := newLab(t)
	pwFile := l.seedVault("personal", "a password", "existing key\nexisting value\n")
	l.editorWrites("new key\nnew value\n")

	l.Run("add", "-v", "personal", "-p", pwFile).
		AssertOK().
		AssertStderr("1 secret added")

	got := l.export("personal", pwFile)
	for _, want := range []string{"existing value", "new value"} {
		if !strings.Contains(got, want) {
			t.Fatalf("expected the vault to contain %q, got %q", want, got)
		}
	}
}

func TestAnAddThatAddsNothingWritesNothing(t *testing.T) {
	l := newLab(t)
	pwFile := l.seedVault("personal", "a password", "a key\na value\n")
	path := l.VaultPath("personal")
	before := readFile(t, path)

	l.Run("add", "-v", "personal", "-p", pwFile).
		AssertOK().
		AssertStderr("No secrets added to vault personal")

	if readFile(t, path) != before {
		t.Error("expected an add of nothing to leave the vault's bytes as they were")
	}
}

func TestTheYesFlagAnswersTheEmptyingConfirmation(t *testing.T) {
	l := newLab(t)
	pwFile := l.seedVault("personal", "a password", "a key\na value\n\nb key\nb value\n")
	l.Setenv("FAKE_EDITOR_MODE", "clear")

	l.Run("edit", "-v", "personal", "-p", pwFile, "--yes").
		AssertOK().
		AssertStderr("Saved changes to vault personal")

	l.Run("export", "-v", "personal", "-p", pwFile).AssertOK().AssertStdoutEquals("")
}

func TestEmptyingAVaultIsRefusedWhenNobodyCanConfirmIt(t *testing.T) {
	l := newLab(t)
	pwFile := l.seedVault("personal", "a password", "a key\na value\n")
	l.Setenv("FAKE_EDITOR_MODE", "clear")

	// A pipe cannot answer the question, whatever it holds.
	l.RunStdin("y\n", "edit", "-v", "personal", "-p", pwFile).
		AssertFailed().
		AssertStderr("Delete 1 secret, leaving vault personal empty?").
		AssertStderr("Use --yes").
		AssertNoOutput("Saved changes")

	if got := l.export("personal", pwFile); !strings.Contains(got, "a value") {
		t.Fatalf("expected the secrets to survive, got %q", got)
	}
}

func TestAnEditThatRemovesSomeSecretsIsNotConfirmed(t *testing.T) {
	l := newLab(t)
	pwFile := l.seedVault("personal", "a password", "a key\na value\n\nb key\nb value\n")
	l.editorWrites("a key\na value\n")

	l.Run("edit", "-v", "personal", "-p", pwFile).
		AssertOK().
		AssertStderr("Saved changes")

	l.Run("export", "-v", "personal", "-p", pwFile).
		AssertOK().
		AssertStdoutExactly("a key\na value\n")
}

func TestDuplicateKeysAreReported(t *testing.T) {
	l := newLab(t)
	pwFile := l.seedVault("personal", "a password", "shared key\nfirst value\n")
	l.editorWrites("shared key\nsecond value\n")

	l.Run("add", "-v", "personal", "-p", pwFile).
		AssertOK().
		AssertStderr(`2 secrets share the key "shared key"`)

	l.Run("search", "shared", "-v", "personal", "-p", pwFile).
		AssertOK().
		AssertStdout("first value").
		AssertStdout("second value")
}

func TestEditSurvivesAnEditorThatRemovesTheFile(t *testing.T) {
	l := newLab(t)
	pwFile := l.seedVault("personal", "a password", "a key\na value\n")
	l.Setenv("FAKE_EDITOR_MODE", "delete")

	l.Run("edit", "-v", "personal", "-p", pwFile).
		AssertFailed().
		AssertStderr("could not read back the file the editor was given")

	if got := l.export("personal", pwFile); !strings.Contains(got, "a value") {
		t.Fatalf("expected the secrets to survive, got %q", got)
	}
}

// Instructions in the buffer could be saved into a vault, and removing them could
// remove a user's own line, so the format is in "mrs add --help" instead.
func TestTheEditorIsShownTheSecretsAlone(t *testing.T) {
	l := newLab(t)
	pwFile := l.seedVault("personal", "a password", "a key\na value\n")
	input := l.captureEditorInput()

	l.Run("edit", "-v", "personal", "-p", pwFile).AssertOK()

	if got := input(); got != "a key\na value\n" {
		t.Fatalf("expected the editor to be shown the secrets alone, got %q", got)
	}
}

// Unlike edit, add must not write the existing secrets to a plaintext file.
func TestAddOpensTheEditorOnAnEmptyBuffer(t *testing.T) {
	l := newLab(t)
	pwFile := l.seedVault("personal", "a password", "a key\na value\n")
	input := l.captureEditorInput()

	l.Run("add", "-v", "personal", "-p", pwFile).AssertOK()

	if got := input(); got != "" {
		t.Fatalf("expected the editor to be shown an empty buffer, got %q", got)
	}
}

// What parsing does normalise is tested in internal/secret.
func TestSecretsSurviveARoundTripThroughTheEditor(t *testing.T) {
	l := newLab(t)
	pwFile := l.addVault("personal", "a password")
	content := "パスワード: with a colon\n" +
		"🔐 emoji value\n" +
		"value = a\\b/c\"d'e`f$g\n" +
		"user\tpassword\n" +
		"bell\aform\ffeed\vvertical\n" +
		"before\rafter\n" +
		"    IdentityFile ~/.ssh/id\n" +
		"password: trailing  \n" +
		"# Secrets are separated by blank lines.\n" +
		strings.Repeat("0123456789abcdef", 4096) + "\n"
	l.editorWrites(content)

	l.Run("add", "-v", "personal", "-p", pwFile).AssertOK()

	l.Run("export", "-v", "personal", "-p", pwFile).
		AssertOK().
		AssertStdoutExactly(content)
}

func TestAddRejectsAWrongPassword(t *testing.T) {
	l := newLab(t)
	l.seedVault("personal", "a password", "a key\na value\n")
	wrong := l.PasswordFile("wrong.pw", "another password")
	l.editorWrites("new key\nnew value\n")

	l.Run("add", "-v", "personal", "-p", wrong).
		AssertFailed().
		AssertStderr("failed to decrypt")
	l.Run("edit", "-v", "personal", "-p", wrong).
		AssertFailed().
		AssertStderr("failed to decrypt")

	correct := l.PasswordFile("personal.pw", "a password")
	if got := l.export("personal", correct); !strings.Contains(got, "a value") {
		t.Fatalf("expected the secrets to survive, got %q", got)
	}
}

// assertNoPlaintextUnder fails if any file under dir contains one of the given
// secrets.
func assertNoPlaintextUnder(t *testing.T, dir string, secrets ...string) {
	t.Helper()
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatalf("failed to open %s: %s", dir, err)
	}
	defer func() { _ = root.Close() }()

	err = fs.WalkDir(root.FS(), ".", func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		b, err := root.ReadFile(p)
		if err != nil {
			return err
		}
		for _, s := range secrets {
			if strings.Contains(string(b), s) {
				t.Errorf("found plaintext %q in %s", s, filepath.Join(dir, p))
			}
		}
		return nil
	})
	if err != nil {
		t.Fatalf("failed to walk %s: %s", dir, err)
	}
}

// Keys that differ only in case are adjacent in the sorted list, where a looser
// comparison would join them. In a group of three, a secret could be counted
// twice.
func TestOnlyExactlyEqualKeysAreReportedAsDuplicates(t *testing.T) {
	l := newLab(t)
	pwFile := l.PasswordFile("pw", "a password")
	importFile := l.WriteFile("import.txt",
		"a\n1\n\na\n2\n\nA\n3\n\nA\n4\n\nB\n5\n\nb\n6\n\nc\n7\n\nc\n8\n\nc\n9\n")

	l.Run("vault", "add", "personal", "-p", pwFile, "-i", importFile).
		AssertOK().
		AssertStderr(`2 secrets share the key "a"`).
		AssertStderr(`2 secrets share the key "A"`).
		AssertStderr(`3 secrets share the key "c"`).
		AssertNoOutput(`the key "B"`).
		AssertNoOutput(`the key "b"`).
		AssertNoOutput(`2 secrets share the key "c"`)
}

// A GUI editor started without its wait flag returns before the user has saved,
// which must not be reported as a save.
func TestAnEditThatChangesNothingWritesNothing(t *testing.T) {
	l := newLab(t)
	pwFile := l.seedVault("personal", "a password", "a key\na value\n")
	path := l.VaultPath("personal")
	before := readFile(t, path)
	l.Setenv("FAKE_EDITOR_MODE", "noop")

	l.Run("edit", "-v", "personal", "-p", pwFile).
		AssertOK().
		AssertStderr("No changes to vault personal").
		AssertNoOutput("Saved changes")

	if readFile(t, path) != before {
		t.Error("expected an unchanged edit to leave the vault's bytes as they were")
	}
}
