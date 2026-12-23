package config

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// stubLookPath makes the fallback deterministic, whatever is installed on the
// machine running the tests: only the named editors are on PATH.
func stubLookPath(t *testing.T, present ...string) {
	t.Helper()
	original := lookPath
	t.Cleanup(func() { lookPath = original })
	lookPath = func(name string) (string, error) {
		if slices.Contains(present, name) {
			return "/usr/bin/" + name, nil
		}
		return "", exec.ErrNotFound
	}
}

func TestTheFallbackEditorIsTheFirstOneOnPath(t *testing.T) {
	tests := []struct {
		name     string
		present  []string
		expected []string
	}{
		{"All three", []string{"vim", "vi", "nano"}, []string{"vim", "-n", "-i", "NONE"}},
		{"No vim", []string{"nano", "vi"}, []string{"vi"}},
		{"Only nano", []string{"nano"}, []string{"nano"}},
		{"None on PATH", nil, []string{"vim", "-n", "-i", "NONE"}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Setenv("VISUAL", "")
			t.Setenv("EDITOR", "")
			stubLookPath(t, tt.present...)
			got := Editor()
			if !slices.Equal(got, tt.expected) {
				t.Errorf("Editor() = %q, expected %q", got, tt.expected)
			}
		})
	}
}

func TestTheEditorCommandIsSplitAsAShellWouldSplitIt(t *testing.T) {
	tests := []struct {
		name     string
		editor   string
		expected []string
	}{
		// "ed" is off the stubbed PATH, so this case fails if $EDITOR is
		// ignored; the fallback would answer "vim".
		{"Custom editor", "ed", []string{"ed"}},
		{"Editor with arguments", "vim -n", []string{"vim", "-n"}},
		{"Surrounding whitespace", "  code -w  ", []string{"code", "-w"}},
		{"Repeated whitespace", "emacsclient  -t", []string{"emacsclient", "-t"}},
		{"Tab between arguments", "emacsclient\t-t", []string{"emacsclient", "-t"}},
		{"Quoted path", `"/opt/my editor/bin" -n`, []string{"/opt/my editor/bin", "-n"}},
		{"Single quoted argument", `vim '+set noswapfile'`, []string{"vim", "+set noswapfile"}},
		{"Escaped space", `/opt/my\ editor -n`, []string{"/opt/my editor", "-n"}},
		{"Argument that is only an escape", `vim \+`, []string{"vim", "+"}},
		{"Backslash inside single quotes", `vim '\n'`, []string{"vim", `\n`}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Setenv("VISUAL", "")
			t.Setenv("EDITOR", tt.editor)
			stubLookPath(t, "vim", "vi", "nano")
			got := Editor()
			if !slices.Equal(got, tt.expected) {
				t.Errorf("Editor() = %q, expected %q", got, tt.expected)
			}
		})
	}
}

func TestVisualIsPreferredToEditorUnlessItIsEmpty(t *testing.T) {
	tests := []struct {
		name     string
		visual   string
		editor   string
		expected []string
	}{
		// "emacs" is off the stubbed PATH, so this case fails if both
		// variables are ignored; the fallback would answer "vim".
		{"Visual wins", "emacs", "ed", []string{"emacs"}},
		{"Visual only", "vim -n", "", []string{"vim", "-n"}},
		{"Empty visual falls through", "", "ed", []string{"ed"}},
		{"Whitespace visual falls through", "   ", "ed", []string{"ed"}},
		{"Neither", "", "", []string{"vim", "-n", "-i", "NONE"}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Setenv("VISUAL", tt.visual)
			t.Setenv("EDITOR", tt.editor)
			stubLookPath(t, "vim", "vi", "nano")
			got := Editor()
			if !slices.Equal(got, tt.expected) {
				t.Errorf("Editor() = %q, expected %q", got, tt.expected)
			}
		})
	}
}

// A relative data directory would name a different directory from each working
// directory. $MRS_HOME is refused, naming the variable; a relative
// $XDG_DATA_HOME is ignored, as the XDG Base Directory specification says.
func TestARelativeDataDirectoryIsNotUsed(t *testing.T) {
	t.Run("MRS_HOME", func(t *testing.T) {
		for _, v := range []string{"~/secrets", "secrets"} {
			t.Setenv("MRS_HOME", v)
			if _, err := VaultDir(); err == nil || !strings.Contains(err.Error(), "$MRS_HOME must be an absolute path") {
				t.Errorf("VaultDir() with MRS_HOME=%q error = %v, want a refusal naming the variable", v, err)
			}
		}
	})
	t.Run("XDG_DATA_HOME", func(t *testing.T) {
		home := t.TempDir()
		t.Setenv("MRS_HOME", "")
		t.Setenv("HOME", home)
		t.Setenv("XDG_DATA_HOME", "rel/data")
		got, err := VaultDir()
		if err != nil {
			t.Fatalf("VaultDir() error: %v", err)
		}
		if want := filepath.Join(home, ".local", "share", "mrs", "vaults"); got != want {
			t.Errorf("VaultDir() = %q, want %q", got, want)
		}
	})
}

// The system temporary directory is shared by every user, so the parent there
// carries the user's id.
func TestTheSystemTemporaryDirectoryGetsAParentPerUser(t *testing.T) {
	base := t.TempDir()
	t.Setenv("MRS_TEMP", "")
	t.Setenv("XDG_RUNTIME_DIR", "")
	t.Setenv("TMPDIR", base)

	want := filepath.Join(base, fmt.Sprintf("mrs-%d", os.Geteuid()))
	if got := TempParentDir(); got != want {
		t.Errorf("TempParentDir() = %q, want %q", got, want)
	}
}
