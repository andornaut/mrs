package crypto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
)

const (
	minSaltLen = 32
	// CurrentIterations is the only iteration count mrs reads or writes a vault
	// with. A fallback to a lower count would keep a vault that nobody saves at
	// the weaker derivation indefinitely.
	CurrentIterations = 600000
)

// Wipe zeroes buf, to clear sensitive data from memory.
func Wipe(buf []byte) {
	clear(buf)
}

// Decrypt opens data that Encrypt sealed under the same password and salt.
func Decrypt(data []byte, password []byte, salt string) ([]byte, error) {
	k, err := key(password, salt, CurrentIterations)
	if err != nil {
		return nil, err
	}
	defer Wipe(k[:])
	return open(data, k)
}

// oldIterations is the count mrs used before CurrentIterations.
const oldIterations = 4096

// SealedAtOldIterations reports whether password opens data at the iteration
// count mrs used before CurrentIterations. A caller asks after Decrypt has
// failed, to tell the owner of an old vault that their password is right. The
// plaintext is discarded.
func SealedAtOldIterations(data []byte, password []byte, salt string) bool {
	k, err := key(password, salt, oldIterations)
	if err != nil {
		return false
	}
	defer Wipe(k[:])
	plaintext, err := open(data, k)
	if err != nil {
		return false
	}
	Wipe(plaintext)
	return true
}

// Encrypt seals data under a key derived from password and salt.
func Encrypt(data []byte, password []byte, salt string) ([]byte, error) {
	k, err := key(password, salt, CurrentIterations)
	if err != nil {
		return nil, err
	}
	defer Wipe(k[:])
	return seal(data, k)
}

// seal and open are copied from github.com/gtank/cryptopasta (encrypt.go, as
// of commit 1f550f6f2f69), whose author dedicated it to the public domain
// under CC0 with the stated intent that it be copied into a caller rather than
// imported. The construction is 256-bit AES-GCM under a random 96-bit nonce,
// written as nonce|ciphertext|tag. Every vault is in that format, so changing
// it needs a migration. Take a different construction from a reviewed library.
//
// The nonce must never repeat under one key, so seal generates one per call.
func seal(plaintext []byte, k *[32]byte) ([]byte, error) {
	gcm, err := newGCM(k)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, err
	}
	// The first argument is the prefix of the output.
	return gcm.Seal(nonce, nonce, plaintext, nil), nil
}

// open decrypts what seal produced. It returns an error, and no plaintext, for
// the wrong key and for altered ciphertext alike.
func open(ciphertext []byte, k *[32]byte) ([]byte, error) {
	gcm, err := newGCM(k)
	if err != nil {
		return nil, err
	}
	n := gcm.NonceSize()
	if len(ciphertext) < n {
		return nil, errors.New("malformed ciphertext")
	}
	return gcm.Open(nil, ciphertext[:n], ciphertext[n:], nil)
}

func newGCM(k *[32]byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(k[:])
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

// Salt returns a random salt of minSaltLen base64url characters.
func Salt() (string, error) {
	unencodedSalt := make([]byte, minSaltLen*3/4)
	_, err := io.ReadFull(rand.Reader, unencodedSalt)
	if err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(unencodedSalt), nil
}

func key(password []byte, salt string, iterations int) (*[32]byte, error) {
	if len(salt) < minSaltLen {
		return nil, fmt.Errorf("salt must be at least %d characters, but is %d", minSaltLen, len(salt))
	}
	var arr [32]byte
	// pbkdf2.Key takes the password as a string, a copy that cannot be wiped.
	k, err := pbkdf2.Key(sha256.New, string(password), []byte(salt), iterations, len(arr))
	if err != nil {
		return nil, err
	}
	copy(arr[:], k)
	Wipe(k)
	return &arr, nil
}

// SecureCompare reports whether a and b are equal, in constant time.
func SecureCompare(a, b []byte) bool {
	return subtle.ConstantTimeCompare(a, b) == 1
}
