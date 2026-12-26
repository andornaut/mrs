package e2e

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestEditorPathMayContainSpaces(t *testing.T) {
	l := newLab(t)
	pwFile := l.addVault("personal", "a password")

	dir := filepath.Join(l.UserHome, "my editors")
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatalf("failed to create %s: %s", dir, err)
	}
	spaced := filepath.Join(dir, "my editor")
	b, err := os.ReadFile(editorBin)
	if err != nil {
		t.Fatalf("failed to read the fake editor: %s", err)
	}
	if err := os.WriteFile(spaced, b, 0700); err != nil {
		t.Fatalf("failed to write %s: %s", spaced, err)
	}

	// Other ways to quote are tested in internal/config.
	l.Setenv("EDITOR", `"`+spaced+`" -n`)
	l.Setenv("FAKE_EDITOR_EXPECT_ARGS", "-n")
	l.editorAppends("a key\na value\n")

	l.Run("edit", "-v", "personal", "-p", pwFile).AssertOK()

	if got := l.export("personal", pwFile); !strings.Contains(got, "a value") {
		t.Fatalf("expected the edit to be saved, got %q", got)
	}
}

func TestAMissingEditorIsReportedClearly(t *testing.T) {
	l := newLab(t)
	pwFile := l.addVault("personal", "a password")
	l.Setenv("EDITOR", "no-such-editor-exists")

	// In mrs's own wording, because the error exec returns names the command
	// too.
	l.Run("edit", "-v", "personal", "-p", pwFile).
		AssertFailed().
		AssertStderr(`editor "no-such-editor-exists" failed`)
}

func TestAFailingEditorLeavesTheVaultUnchangedAndNoPlaintext(t *testing.T) {
	l := newLab(t)
	pwFile := l.seedVault("personal", "a password", "a key\nthe-secret-value\n")
	before := readFile(t, l.VaultPath("personal"))

	l.Setenv("FAKE_EDITOR_MODE", "fail")
	l.Run("edit", "-v", "personal", "-p", pwFile).AssertFailed()

	if after := readFile(t, l.VaultPath("personal")); after != before {
		t.Fatal("expected a failed editor session to leave the vault untouched")
	}
	assertNoPlaintextUnder(t, l.Temp, "the-secret-value")
}
