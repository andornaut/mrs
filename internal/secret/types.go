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

// secret is one secret's plaintext. It is bytes rather than a string so that it
// can be wiped: a string is immutable, so a secret held as one stays in memory
// until the collector runs, and every copy made along the way stays with it.
type secret []byte

// Key returns the secret's first line, which is what a search matches on. It
// shares the secret's memory, so wiping the secret wipes the key with it.
func (s secret) Key() []byte {
	if before, _, ok := bytes.Cut(s, []byte{'\n'}); ok {
		return before
	}
	return s
}

// compareFold orders a before b ignoring case. It folds as it reads, rather
// than lowercasing both first, which would leave an unwipeable copy of two
// keys behind for every comparison a sort makes.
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
	// Stable, so that secrets sharing a key keep the order they were typed in
	// rather than being shuffled by each save.
	slices.SortStableFunc(secrets, func(a, b secret) int {
		return compareFold(a.Key(), b.Key())
	})
	return &secretList{secrets}
}

// maxLineLen bounds the length of a single line of secrets. A value is often a
// single long line - a certificate or a token pasted without line breaks - so
// the limit is generous; what it guards against is a file that is not secrets
// at all being read into memory a line at a time.
const maxLineLen = 16 * 1024 * 1024

// parseSecrets parses plaintext into secrets, copying what it keeps so that the
// caller can wipe what it was given. Each secret's copy is allocated at its
// exact size: growing a buffer with append would abandon an unwipeable copy of
// the lines already appended on every reallocation. The secretList owns its
// copies, and its Wipe method is what clears them.
func parseSecrets(plaintext []byte) (*secretList, error) {
	var (
		lines   [][]byte // the current secret's lines, aliasing plaintext
		size    int      // its size once each line is terminated by '\n'
		secrets []secret
	)
	// A file saved by an editor on Windows may begin with a byte order mark,
	// which would otherwise become part of the first key.
	plaintext = bytes.TrimPrefix(plaintext, []byte("\ufeff"))
	flush := func() {
		if size == 0 {
			return
		}
		entry := make([]byte, 0, size)
		for _, line := range lines {
			entry = append(entry, line...)
			// The line terminator is stripped below, so re-add one here.
			entry = append(entry, '\n')
		}
		secrets = append(secrets, secret(entry))
		lines, size = lines[:0], 0
	}
	for line := range bytes.Lines(plaintext) {
		// bytes.Lines keeps the newline, and a vault edited on Windows has to
		// round-trip like any other, so every trailing carriage return goes
		// with it. Every one, not just one: a line re-read after a save is
		// terminated by the newline written in flush, so stripping one at a
		// time would shed another on each save from a value that ends in one.
		line = bytes.TrimRight(line, "\r\n")
		if len(line) > maxLineLen {
			// The secrets already copied have no other owner to wipe them.
			newSecretList(secrets).Wipe()
			return nil, fmt.Errorf("a line of secrets is longer than the %d MiB limit", maxLineLen/(1024*1024))
		}
		// A line is stored as it was typed. Only the test for a blank line -
		// the separator between secrets - ignores whitespace, so that a value
		// that is indented, or that ends in a space, survives a round trip.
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

// Wipe zeroes every secret in the secretList. A secretList built by a search
// holds the same secrets as the one it was searched from, so wiping either
// wipes both.
func (s *secretList) Wipe() {
	for _, secret := range s.secrets {
		crypto.Wipe(secret)
	}
}

// Combined returns a new secretList holding both lists' secrets, re-sorted
// by key
func (s *secretList) Combined(o *secretList) *secretList {
	return newSecretList(slices.Concat(s.secrets, o.secrets))
}

// Search returns the secrets whose keys match the given regular expression,
// or, when includeValues is true, the ones whose whole contents do. The result
// aliases the receiver's secrets, and is not re-sorted: a subsequence of a
// sorted list is sorted.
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

// Bytes returns the secrets as a vault is written: each ends in a newline, and
// a blank line separates one from the next. It is a copy, sized once so that
// growing it cannot leave a half-filled buffer behind, and the caller is
// responsible for wiping it.
func (s *secretList) Bytes() []byte {
	if len(s.secrets) == 0 {
		return nil
	}
	n := len(s.secrets) - 1
	// A literal leading mark needs a file marker so parsing consumes no key data.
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

// Len returns the number of secrets.
func (s *secretList) Len() int {
	return len(s.secrets)
}
