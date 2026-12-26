package e2e

import (
	"strings"
	"testing"
)

// searchVault is a vault whose keys and values share no words, so that a test can
// tell which of the two a search looked at.
const searchVault = "github\nuser: alice\ntoken: abc123\n\n" +
	"email\nuser: bob\npass: sekrit\n\n" +
	"bank account\npin: 9999\n"

func TestSearchPrintsTheWholeMatchingSecret(t *testing.T) {
	l := newLab(t)
	pwFile := l.seedVault("work", "a password", searchVault)

	l.Run("search", "-v", "work", "-p", pwFile, "github").
		AssertOK().
		AssertStdoutExactly("github\nuser: alice\ntoken: abc123\n").
		AssertStderr("1 secret matched \"github\" in vault work")
}

func TestSearchIsCaseInsensitive(t *testing.T) {
	l := newLab(t)
	pwFile := l.seedVault("work", "a password", searchVault)

	l.Run("search", "-v", "work", "-p", pwFile, "GitHub").
		AssertOK().
		AssertStderr("1 secret matched").
		AssertStdout("token: abc123")
}

func TestSearchJoinsItsArgumentsWithWhitespace(t *testing.T) {
	l := newLab(t)
	// Joining the arguments with a single space would not match this key.
	const spaced = "bank \t account\npin: 9999\n"
	pwFile := l.seedVault("work", "a password", spaced)

	l.Run("search", "-v", "work", "-p", pwFile, "bank", "account").
		AssertOK().
		AssertStdoutExactly(spaced).
		AssertStderr("1 secret matched \"bank account\" in vault work")

	// The report quotes what the user typed, not the pattern built from it.
	r := l.Run("search", "-v", "work", "-p", pwFile, "BANK", "account").
		AssertOK().
		AssertStderr(`matched "BANK account" in vault work`)
	for _, unwanted := range []string{"(?i)", `\s+`, "regular expression"} {
		if strings.Contains(r.Stderr, unwanted) {
			t.Errorf("expected the report not to contain %q, got %q", unwanted, r.Stderr)
		}
	}
}

func TestSearchIgnoresValuesByDefault(t *testing.T) {
	l := newLab(t)
	pwFile := l.seedVault("work", "a password", searchVault)

	// "alice" appears only in a value.
	l.Run("search", "-v", "work", "-p", pwFile, "alice").
		AssertFailed().
		AssertStdoutExactly("").
		AssertStderr("No secrets matched \"alice\" in vault work").
		// Matching nothing is a result, so it is not worded as a failure.
		AssertNoOutput("Error").
		AssertNoOutput("abc123")
}

func TestSearchFullLooksAtValuesToo(t *testing.T) {
	l := newLab(t)
	pwFile := l.seedVault("work", "a password", searchVault)

	l.Run("search", "-v", "work", "-p", pwFile, "--full", "alice").
		AssertOK().
		AssertStdoutExactly("github\nuser: alice\ntoken: abc123\n").
		AssertStderr("1 secret matched \"alice\" in vault work")
}

func TestSearchPrintsEveryMatchSeparatedByABlankLine(t *testing.T) {
	l := newLab(t)
	pwFile := l.seedVault("work", "a password",
		"alpha\nalpha value\n\nbeta\nbeta value\n\ngamma\ngamma value\n") //nolint:dupword // a fixture is a key line then its value line; the repeat is the data

	// The shape of the vault itself, so that `vault add --import-file` can read
	// the output.
	l.Run("search", "-v", "work", "-p", pwFile, "a").
		AssertOK().
		AssertStdoutExactly("alpha\nalpha value\n\nbeta\nbeta value\n\ngamma\ngamma value\n"). //nolint:dupword // a fixture is a key line then its value line; the repeat is the data
		AssertStderr("3 secrets matched \"a\" in vault work")
}

func TestSearchRejectsAnInvalidRegularExpression(t *testing.T) {
	l := newLab(t)
	pwFile := l.seedVault("work", "a password", searchVault)

	// The error names what the user typed, not the pattern built from it.
	l.Run("search", "-v", "work", "-p", pwFile, "github", "[").
		AssertFailed().
		AssertStderr("invalid regular expression \"[\"").
		AssertNoOutput("(?")
}

func TestSearchKeepsAnAlternationWithinItsArgument(t *testing.T) {
	l := newLab(t)
	pwFile := l.seedVault("work", "a password", "aws dev\nk: 1\n\naws prod\nk: 2\n\ngcp prod\nk: 3\n")

	l.Run("search", "-v", "work", "-p", pwFile, "aws|gcp", "prod").
		AssertOK().
		AssertStderr("2 secrets matched").
		AssertNoOutput("aws dev")
}

// A \Q that an argument leaves open must not quote the group mrs wraps around it,
// nor the arguments after it.
func TestSearchClosesAQuoteLeftOpenInAnArgument(t *testing.T) {
	l := newLab(t)
	pwFile := l.seedVault("work", "a password", "example.com login\nk: 1\n\nexamplexcom\nk: 2\n")

	l.Run("search", "-v", "work", "-p", pwFile, `\Q.com`).
		AssertOK().
		AssertStderr("1 secret matched").
		AssertNoOutput("examplexcom")
	l.Run("search", "-v", "work", "-p", pwFile, `\Q.com`, "log.n").
		AssertOK().
		AssertStderr("1 secret matched").
		AssertStdout("example.com login")
}

func TestSearchFullAnchorsMatchEachLine(t *testing.T) {
	l := newLab(t)
	pwFile := l.seedVault("work", "a password", searchVault)

	l.Run("search", "-v", "work", "-p", pwFile, "-f", "abc123$").
		AssertOK().
		AssertStderr("1 secret matched").
		AssertStdout("github")
	l.Run("search", "-v", "work", "-p", pwFile, "-f", "^pin:").
		AssertOK().
		AssertStderr("1 secret matched").
		AssertStdout("bank account")
}

func TestSearchReportsAMissingVault(t *testing.T) {
	l := newLab(t)
	pwFile := l.PasswordFile("pw", "a password")

	l.Run("search", "-v", "nosuch", "-p", pwFile, "github").
		AssertFailed().
		AssertStderr("not found").
		AssertStderr(`Run "mrs vault add <name>" to add one`)
}

func TestSearchLeavesNoPlaintextBehind(t *testing.T) {
	l := newLab(t)
	pwFile := l.seedVault("work", "a password", searchVault)

	l.Run("search", "-v", "work", "-p", pwFile, "--full", "sekrit").AssertOK()

	assertNoPlaintextUnder(t, l.Temp, "sekrit", "abc123")
	assertNoPlaintextUnder(t, l.VaultDir(), "sekrit", "abc123")
}
