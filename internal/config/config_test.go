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

// stubLookPath makes only the named editors appear to be on PATH, whatever is
// installed.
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

// vimArgv keeps vim from writing secrets outside the file it is given.
var vimArgv = []string{"vim", "-n", "-i", "NONE", "-c", "set nobackup nowritebackup noundofile"}

func TestTheFallbackEditorIsTheFirstOneOnPath(t *testing.T) {
	tests := []struct {
		name     string
		present  []string
		expected []string
	}{
		{"All three", []string{"vim", "vi", "nano"}, vimArgv},
		{"No vim", []string{"nano", "vi"}, []string{"vi"}},
		{"Only nano", []string{"nano"}, []string{"nano"}},
		{"None on PATH", nil, vimArgv},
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
		// Were $EDITOR ignored, the fallback would answer "vim".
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
		{"Visual wins", "emacs", "ed", []string{"emacs"}},
		{"Visual only", "vim -n", "", []string{"vim", "-n"}},
		{"Empty visual falls through", "", "ed", []string{"ed"}},
		{"Whitespace visual falls through", "   ", "ed", []string{"ed"}},
		{"Neither", "", "", vimArgv},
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

func TestTheMostSpecificVariableNamesTheVaultDirectory(t *testing.T) {
	for _, tt := range []struct {
		name              string
		mrsHome, dataHome string
		want              string
	}{
		{"MRS_HOME wins", "/mrs-home", "/data-home", "/mrs-home/vaults"},
		{"XDG_DATA_HOME without it", "", "/data-home", "/data-home/mrs/vaults"},
		{"HOME without either", "", "", "/home/user/.local/share/mrs/vaults"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Setenv("MRS_HOME", tt.mrsHome)
			t.Setenv("XDG_DATA_HOME", tt.dataHome)
			t.Setenv("HOME", "/home/user")
			got, err := VaultDir()
			if err != nil {
				t.Fatalf("VaultDir() error: %v", err)
			}
			if got != tt.want {
				t.Errorf("VaultDir() = %q, want %q", got, tt.want)
			}
		})
	}
}

// $XDG_RUNTIME_DIR comes before the system temporary directory, because it is
// already private to the user and cleared on logout.
func TestTheMostSpecificVariableNamesTheTemporaryDirectory(t *testing.T) {
	for _, tt := range []struct {
		name                string
		mrsTemp, runtimeDir string
		want                string
	}{
		{"MRS_TEMP wins", "/mrs-temp", "/runtime", "/mrs-temp/mrs"},
		{"XDG_RUNTIME_DIR without it", "", "/runtime", "/runtime/mrs"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Setenv("MRS_TEMP", tt.mrsTemp)
			t.Setenv("XDG_RUNTIME_DIR", tt.runtimeDir)
			t.Setenv("TMPDIR", "/system-tmp")
			if got := TempParentDir(); got != tt.want {
				t.Errorf("TempParentDir() = %q, want %q", got, tt.want)
			}
		})
	}
}

// A relative $MRS_HOME is refused; a relative $XDG_DATA_HOME is ignored, as the
// XDG Base Directory specification says.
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

// The system temporary directory is shared by every user.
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
