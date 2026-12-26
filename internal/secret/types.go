package secret

import (
	"bytes"
	"cmp"
	"fmt"
	"regexp"
	"slices"
	"unicode"
	"unicode/utf8"

	"github.com/andornaut/mrs/internal/crypto"
)

// secret is one secret's plaintext. It is bytes because a string cannot be
// wiped.
type secret []byte

// Key returns the secret's first line, which shares the secret's memory.
func (s secret) Key() []byte {
	if before, _, ok := bytes.Cut(s, []byte{'\n'}); ok {
		return before
	}
	return s
}

// compareFold compares a and b ignoring case. It folds as it reads, because
// lowercasing the keys first would leave copies that are not wiped.
func compareFold(a, b []byte) int {
	for len(a) > 0 && len(b) > 0 {
		ra, na := utf8.DecodeRune(a)
		rb, nb := utf8.DecodeRune(b)
		la, lb := unicode.ToLower(ra), unicode.ToLower(rb)
		if la != lb {
			return cmp.Compare(la, lb)
		}
		a, b = a[na:], b[nb:]
	}
	return cmp.Compare(len(a), len(b))
}

// secretList is the secrets of one vault, sorted by key.
type secretList struct {
	secrets []secret
}

func newSecretList(secrets []secret) *secretList {
	// Stable, so that a save does not shuffle secrets that share a key.
	slices.SortStableFunc(secrets, func(a, b secret) int {
		return compareFold(a.Key(), b.Key())
	})
	return &secretList{secrets}
}

// maxLineLen refuses a file that is not secrets, while leaving room for a long
// value such as a certificate pasted without line breaks.
const maxLineLen = 16 * 1024 * 1024

// parseSecrets parses plaintext into secrets, copying what it keeps, so that
// the caller can wipe plaintext. Each copy is allocated at its exact size,
// because growing one would abandon a partial copy that cannot be wiped.
func parseSecrets(plaintext []byte) (*secretList, error) {
	var (
		lines   [][]byte // the current secret's lines, aliasing plaintext
		size    int      // its size once each line is terminated by '\n'
		secrets []secret
	)
	// An editor on Windows may write a byte order mark, which is not part of the
	// first key.
	plaintext = bytes.TrimPrefix(plaintext, []byte("\ufeff"))
	flush := func() {
		if size == 0 {
			return
		}
		entry := make([]byte, 0, size)
		for _, line := range lines {
			entry = append(entry, line...)
			entry = append(entry, '\n')
		}
		secrets = append(secrets, secret(entry))
		lines, size = lines[:0], 0
	}
	for line := range bytes.Lines(plaintext) {
		// Every trailing carriage return, not just the one of a CRLF: stripping
		// one at a time would change the value again on each save.
		line = bytes.TrimRight(line, "\r\n")
		if len(line) > maxLineLen {
			newSecretList(secrets).Wipe()
			return nil, fmt.Errorf("a line of secrets is longer than the %d MiB limit", maxLineLen/(1024*1024))
		}
		// Only this test ignores whitespace: a line is stored as it was typed.
		if len(bytes.TrimSpace(line)) == 0 {
			flush()
			continue
		}
		lines = append(lines, line)
		size += len(line) + 1
	}
	flush()
	return newSecretList(secrets), nil
}

// Wipe zeroes every secret in the list, including in the lists that Combined
// and Search derived from it, which share its memory.
func (s *secretList) Wipe() {
	for _, secret := range s.secrets {
		crypto.Wipe(secret)
	}
}

// Combined returns a list of both lists' secrets, sorted by key.
func (s *secretList) Combined(o *secretList) *secretList {
	return newSecretList(slices.Concat(s.secrets, o.secrets))
}

// Search returns the secrets whose keys match r or, when includeValues is true,
// whose whole contents do.
func (s *secretList) Search(r *regexp.Regexp, includeValues bool) *secretList {
	var secrets []secret
	for _, sec := range s.secrets {
		target := []byte(sec)
		if !includeValues {
			target = sec.Key()
		}
		if r.Match(target) {
			secrets = append(secrets, sec)
		}
	}
	return &secretList{secrets}
}

// Bytes returns the secrets as a vault is written, with a blank line between
// two. It is a copy, sized once so that growing it leaves no partial copy
// behind, and the caller wipes it.
func (s *secretList) Bytes() []byte {
	if len(s.secrets) == 0 {
		return nil
	}
	n := len(s.secrets) - 1
	// parseSecrets drops one leading mark, so a first key that begins with one
	// needs another before it.
	const byteOrderMark = "\ufeff"
	leadingMark := bytes.HasPrefix(s.secrets[0], []byte(byteOrderMark))
	if leadingMark {
		n += len(byteOrderMark)
	}
	for _, secret := range s.secrets {
		n += len(secret)
	}
	out := make([]byte, 0, n)
	if leadingMark {
		out = append(out, byteOrderMark...)
	}
	for i, secret := range s.secrets {
		if i > 0 {
			out = append(out, '\n')
		}
		out = append(out, secret...)
	}
	return out
}

func (s *secretList) Len() int {
	return len(s.secrets)
}
