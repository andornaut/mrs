package secret

import (
	"bytes"
	"fmt"
	"os"
	"regexp"
	"slices"
	"testing"

	"github.com/andornaut/mrs/internal/crypto"
)

// TestMain gives every test one temporary directory, because internal/fs
// remembers the one it creates for as long as the process runs.
func TestMain(m *testing.M) {
	os.Exit(func() int {
		dir, err := os.MkdirTemp("", "mrs-secret-test")
		if err != nil {
			fmt.Fprintf(os.Stderr, "failed to create the temporary directory: %s\n", err)
			return 1
		}
		defer func() { _ = os.RemoveAll(dir) }()
		if err := os.Setenv("MRS_TEMP", dir); err != nil {
			fmt.Fprintf(os.Stderr, "failed to set $MRS_TEMP: %s\n", err)
			return 1
		}
		return m.Run()
	}())
}

// The editor's file is gone once editSecrets returns, so a signal must already
// be made to wait for the save by then.
func TestAnEditIsHeldForItsSaveWhenTheEditorReturns(t *testing.T) {
	t.Setenv("VISUAL", "true")

	edited, err := editSecrets([]byte("a key\na value\n"))
	if err != nil {
		t.Fatalf("editSecrets() error: %v", err)
	}
	defer edited.Wipe()
	if saving.TryLock() {
		t.Error("editSecrets() returned without holding saving")
	}
	saving.Unlock()

	// A failure leaves nothing to save, so nothing to wait for.
	t.Setenv("VISUAL", "rm")
	if _, err := editSecrets(nil); err == nil {
		t.Fatal("editSecrets() succeeded though the editor removed the file")
	}
	if !saving.TryLock() {
		t.Fatal("editSecrets() failed and still holds saving")
	}
	saving.Unlock()
}

func TestEveryLineIsPartOfASecretIncludingOneThatBeginsWithAHash(t *testing.T) {
	// A line that begins with a "#" is not a comment.
	input := `
Key1
Value1
More Value1

Key2
#Value2

Key3
Value3
`
	b, err := parseSecrets([]byte(input))
	if err != nil {
		t.Fatalf("parseSecrets failed: %v", err)
	}

	if b.Len() != 3 {
		t.Errorf("expected 3 secrets, got %d", b.Len())
	}

	expectedKeys := []string{"Key1", "Key2", "Key3"}
	for i, key := range expectedKeys {
		if string(b.secrets[i].Key()) != key {
			t.Errorf("expected key %d to be %q, got %q", i, key, b.secrets[i].Key())
		}
	}
	if got := string(b.secrets[1]); got != "Key2\n#Value2\n" {
		t.Errorf("expected a value beginning with # to be kept, got %q", got)
	}
}

func TestParseSecretsPreservesWhitespaceWithinSecrets(t *testing.T) {
	input := "Key1\n  indented\ntrailing   \n\nKey2\nValue2\n"
	b, err := parseSecrets([]byte(input))
	if err != nil {
		t.Fatalf("parseSecrets failed: %v", err)
	}
	if got, expected := string(b.secrets[0]), "Key1\n  indented\ntrailing   \n"; got != expected {
		t.Errorf("expected %q, got %q", expected, got)
	}
}

func TestASearchLooksAtKeysAndAtValuesOnlyWithFull(t *testing.T) {
	// "red" appears in two values and in no key, so that a key search that also
	// matched values would fail.
	b := newSecretList([]secret{
		secret("Apple\ncolor: red"),
		secret("Banana\ncolor: yellow"),
		secret("Cherry\ncolor: red"),
	})

	tests := []struct {
		name          string
		includeValues bool
		pattern       string
		want          []string
	}{
		{"a key", false, "(?i)apple", []string{"Apple"}},
		{"a value is not a key", false, "(?i)red", nil},
		{"no match at all", false, "Grape", nil},
		{"a value, with --full", true, "(?i)red", []string{"Apple", "Cherry"}},
		{"a key, with --full", true, "(?i)banana", []string{"Banana"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := b.Search(regexp.MustCompile(tt.pattern), tt.includeValues)
			keys := make([]string, 0, got.Len())
			for _, s := range got.secrets {
				keys = append(keys, string(s.Key()))
			}
			if !slices.Equal(keys, tt.want) {
				t.Errorf("matched %v, want %v", keys, tt.want)
			}
		})
	}
}

// A key that is another's prefix comes first.
func TestSecretsAreSortedIgnoringCase(t *testing.T) {
	b := newSecretList([]secret{
		secret("Zebra\nvalue"),
		secret("apple\nvalue"),
		secret("Banana\nvalue"),
		secret("app\nvalue"),
		// Already in order, so the sort compares the longer key against the
		// one it begins, which the pair above does not reach.
		secret("aws\nvalue"),
		secret("aws key\nvalue"),
	})

	want := []string{"app", "apple", "aws", "aws key", "Banana", "Zebra"}
	got := make([]string, 0, b.Len())
	for _, s := range b.secrets {
		got = append(got, string(s.Key()))
	}
	if !slices.Equal(got, want) {
		t.Errorf("sorted %v, want %v", got, want)
	}
}

// A sort that is not stable shuffles secrets that share a key, but only in a
// list too long for it to sort by insertion.
func TestSecretsSharingAKeyKeepTheirOrder(t *testing.T) {
	secrets := make([]secret, 100)
	for i := range secrets {
		key := []string{"Shared", "other", "shared"}[i%3]
		secrets[i] = secret(fmt.Sprintf("%s\n%03d\n", key, i))
	}
	b := newSecretList(secrets)

	for i := 1; i < b.Len(); i++ {
		prev, next := b.secrets[i-1], b.secrets[i]
		if compareFold(prev.Key(), next.Key()) == 0 && string(prev[len(prev.Key()):]) > string(next[len(next.Key()):]) {
			t.Fatalf("%q was sorted before %q, which was typed first", prev, next)
		}
	}
}

func TestCombiningTwoListsKeepsBothInKeyOrder(t *testing.T) {
	// Out of key order when concatenated, so that a Combined that did not sort
	// would fail.
	b1 := newSecretList([]secret{secret(`b
val`)})
	b2 := newSecretList([]secret{secret(`A
val`)})

	combined := b1.Combined(b2)
	if combined.Len() != 2 {
		t.Errorf("Combined expected 2 secrets, got %d", combined.Len())
	}

	if string(combined.secrets[0].Key()) != "A" || string(combined.secrets[1].Key()) != "b" {
		t.Errorf("Combined secrets out of order or incorrect")
	}
}

func TestTheKeyIsTheFirstLineOfASecret(t *testing.T) {
	s := secret(`My Key
My Value
More Value`)
	if string(s.Key()) != "My Key" {
		t.Errorf("Key() expected %q, got %q", "My Key", s.Key())
	}

	s2 := secret("SingleLineKey")
	if string(s2.Key()) != "SingleLineKey" {
		t.Errorf("Key() expected %q, got %q", "SingleLineKey", s2.Key())
	}
}

func TestASecretListOwnsAndWipesItsSecrets(t *testing.T) {
	plaintext := []byte("Key1\nValue1\n\nKey2\nValue2\n")
	b, err := parseSecrets(plaintext)
	if err != nil {
		t.Fatalf("parseSecrets failed: %v", err)
	}

	// A caller can wipe the plaintext as soon as it has been parsed.
	crypto.Wipe(plaintext)
	if got := string(b.secrets[0]); got != "Key1\nValue1\n" {
		t.Errorf("expected the secretList to hold its own copy, got %q", got)
	}

	// Bytes returns a copy, so that Search can return matches and wipe the rest.
	out := b.Bytes()
	if got := string(out); got != "Key1\nValue1\n\nKey2\nValue2\n" {
		t.Fatalf("Bytes() = %q", got)
	}
	held := b.secrets[0]
	b.Wipe()
	if string(out) != "Key1\nValue1\n\nKey2\nValue2\n" {
		t.Errorf("expected Bytes() to be a copy, got %q", out)
	}
	for _, c := range held {
		if c != 0 {
			t.Fatalf("expected every secret to be zeroed, got %q", held)
		}
	}
}

// Stripping one at a time would remove another on every save.
func TestEveryTrailingCarriageReturnIsStripped(t *testing.T) {
	for desc, tt := range map[string]struct{ in, want string }{
		"a CRLF line ending":       {"key\r\nvalue\r\n", "key\nvalue\n"},
		"a lone trailing return":   {"key\nvalue\r", "key\nvalue\n"},
		"several trailing returns": {"key\nvalue\r\r\r\n", "key\nvalue\n"},
		"one within a line":        {"key\nbefore\rafter\n", "key\nbefore\rafter\n"},
	} {
		t.Run(desc, func(t *testing.T) {
			b, err := parseSecrets([]byte(tt.in))
			if err != nil {
				t.Fatalf("parseSecrets() error: %v", err)
			}
			if got := string(b.Bytes()); got != tt.want {
				t.Errorf("parseSecrets(%q) wrote back %q, want %q", tt.in, got, tt.want)
			}
		})
	}
}

// A first parse may normalise, but parsing what Bytes wrote must change nothing,
// or a vault would drift every time it was saved.
func FuzzParseSecretsRoundTripsWhatItAccepts(f *testing.F) {
	for _, seed := range []string{
		"",
		"key\nvalue\n",
		"key",
		"\n\n\n",
		"a\n\n\n\nb\n",
		"key\r\nvalue\r\n",
		"  \t \nkey\nvalue\n",
		"key\nvalue\n\nkey\nanother\n",
		"Zebra\nv\n\napple\nv\n",
		"app\nv\n\nApp\nv\n\nAPP\nv\n",
		"key\n\x00binary\n",
		"#not a comment\nvalue\n",
		"  indented\ntrailing   \n",
		"\n\ufeff",
	} {
		f.Add([]byte(seed))
	}

	f.Fuzz(func(t *testing.T, in []byte) {
		first, err := parseSecrets(in)
		if err != nil {
			// The only refusal is a line past the limit.
			if len(in) > maxLineLen {
				t.Skip()
			}
			t.Fatalf("parseSecrets(%q) = %v", in, err)
		}
		out := first.Bytes()

		second, err := parseSecrets(out)
		if err != nil {
			t.Fatalf("parseSecrets() refused what Bytes() wrote for %q: %v", in, err)
		}
		if again := second.Bytes(); !bytes.Equal(out, again) {
			t.Fatalf("parsing is not a fixed point for %q:\n first  %q\n second %q", in, out, again)
		}

		// The round trip needs every secret to end in a newline and to hold no
		// blank line, which the next parse would split it on.
		for _, s := range first.secrets {
			if len(s) == 0 {
				t.Fatalf("parseSecrets(%q) kept an empty secret", in)
			}
			if s[len(s)-1] != '\n' {
				t.Fatalf("parseSecrets(%q) kept a secret not ending in a newline: %q", in, s)
			}
			for line := range bytes.SplitSeq(s[:len(s)-1], []byte{'\n'}) {
				if len(bytes.TrimSpace(line)) == 0 {
					t.Fatalf("parseSecrets(%q) kept a blank line inside %q", in, s)
				}
			}
		}
	})
}

// An editor on Windows may begin a file with a byte order mark.
func TestALeadingByteOrderMarkIsNotPartOfTheFirstKey(t *testing.T) {
	b, err := parseSecrets([]byte("\xef\xbb\xbfaws\r\nkey one\r\n\r\nbank\r\nacct\r\n"))
	if err != nil {
		t.Fatalf("parseSecrets() error: %v", err)
	}
	defer b.Wipe()
	if got, want := string(b.Bytes()), "aws\nkey one\n\nbank\nacct\n"; got != want {
		t.Errorf("parseSecrets() wrote back %q, want %q", got, want)
	}
}

func TestByteOrderMarksInContentSurviveSerialization(t *testing.T) {
	for name, tt := range map[string]struct {
		input string
		want  []string
	}{
		"a key after a blank line":     {"\n\ufeff", []string{"\ufeff\n"}},
		"a key after the file marker":  {"\ufeff\ufeffkey\nvalue", []string{"\ufeffkey\nvalue\n"}},
		"a key moved first by sorting": {"\uffff\n\n\ufeffkey", []string{"\ufeffkey\n", "\uffff\n"}},
		"a mark inside a value":        {"key\n\ufeffvalue", []string{"key\n\ufeffvalue\n"}},
	} {
		t.Run(name, func(t *testing.T) {
			first, err := parseSecrets([]byte(tt.input))
			if err != nil {
				t.Fatal(err)
			}
			defer first.Wipe()
			out := first.Bytes()
			defer crypto.Wipe(out)
			second, err := parseSecrets(out)
			if err != nil {
				t.Fatal(err)
			}
			defer second.Wipe()
			for _, parsed := range []*secretList{first, second} {
				if parsed.Len() != len(tt.want) {
					t.Fatalf("parsed %d secrets, want %d", parsed.Len(), len(tt.want))
				}
				for i, want := range tt.want {
					if !bytes.Equal(parsed.secrets[i], []byte(want)) {
						t.Errorf("secret %d = %q, want %q", i, parsed.secrets[i], want)
					}
				}
			}
			again := second.Bytes()
			defer crypto.Wipe(again)
			if !bytes.Equal(out, again) {
				t.Errorf("serialization changed from %q to %q", out, again)
			}
		})
	}
}

func TestALineIsRefusedOnlyBeyondTheLimit(t *testing.T) {
	line := bytes.Repeat([]byte("x"), maxLineLen)
	b, err := parseSecrets(append([]byte("key\n"), append(line, '\n')...))
	if err != nil {
		t.Fatalf("parseSecrets() of a %d-byte line: %v", maxLineLen, err)
	}
	b.Wipe()
	if _, err := parseSecrets(append([]byte("key\nx"), append(line, '\n')...)); err == nil {
		t.Fatalf("parseSecrets() of a %d-byte line succeeded, want a refusal", maxLineLen+1)
	}
}
