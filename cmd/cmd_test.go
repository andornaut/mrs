package cmd

import (
	"fmt"
	"os/exec"
	"testing"
)

// A signal can reach mrs and its editor together, and the exit status must not
// depend on which of them ends first.
func TestAnEditorKilledByACaughtSignalExitsAsTheSignalWould(t *testing.T) {
	for _, tt := range []struct {
		sig  string
		want int
	}{
		{"INT", 130},
		{"TERM", 143},
		// Not one mrs catches, so it is an editor that failed.
		{"USR1", exitFailed},
	} {
		err := exec.Command("sh", "-c", "kill -"+tt.sig+" $$").Run()
		if err == nil {
			t.Fatalf("expected sh to be killed by SIG%s", tt.sig)
		}
		if got := ExitCode(fmt.Errorf("editor failed: %w", err)); got != tt.want {
			t.Errorf("ExitCode() for an editor killed by SIG%s = %d, want %d", tt.sig, got, tt.want)
		}
	}
}
