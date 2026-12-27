// Package agecrypt is the one place MailVault encrypts a payload to an
// endpoint's public key. It is deliberately tiny and has exactly one
// direction: this server encrypts, and never decrypts. There is no Decrypt
// function here and there must never be one — holding no identity is what
// makes "we deliver a message we cannot read" a property of the binary
// rather than a promise about its behaviour.
package agecrypt

import (
	"bytes"
	"errors"
	"fmt"
	"io"

	"filippo.io/age"
)

// ErrNotX25519 rejects every recipient form but age's native X25519 key.
// ssh and passphrase recipients are refused rather than supported: an ssh
// recipient sends the operator hunting for which of their keys we meant,
// and a passphrase recipient is a shared secret wearing a public key's
// clothes.
var ErrNotX25519 = errors.New("agecrypt: recipient is not an age X25519 public key")

// ParseRecipient validates an "age1..." string. It is the only accepted
// form; see ErrNotX25519.
func ParseRecipient(s string) (age.Recipient, error) {
	r, err := age.ParseX25519Recipient(s)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrNotX25519, err)
	}
	return r, nil
}

// Encrypt seals plaintext to recipient and returns the binary age file.
//
// Binary, not armored: the reader is a program, and ASCII armor costs 33%
// of the body for the benefit of surviving a copy-paste nobody is doing.
//
// On any error the returned slice is nil. A partially written ciphertext is
// never returned — a caller that posted one would be shipping a body no
// recipient could open.
func Encrypt(plaintext []byte, recipient string) ([]byte, error) {
	r, err := ParseRecipient(recipient)
	if err != nil {
		return nil, err
	}

	// All of the ciphertext's room at once. A buffer left to grow as it is
	// written to allocates about three times the ciphertext on the way.
	buf := bytes.NewBuffer(make([]byte, 0, CiphertextSize(len(plaintext))))
	if err := encryptTo(buf, r, plaintext); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// EncryptTo writes to dst the ciphertext of parts, one after the other as a
// single plaintext, for a single age X25519 recipient.
//
// It is Encrypt for a caller that has the plaintext in pieces and somewhere
// of its own to put the ciphertext: nothing is joined into one piece first,
// so a message is not copied to be encrypted. CiphertextSize says how much
// room dst needs. What was written to dst when an error is returned is not
// a ciphertext.
func EncryptTo(dst io.Writer, recipient string, parts ...[]byte) error {
	r, err := ParseRecipient(recipient)
	if err != nil {
		return err
	}
	return encryptTo(dst, r, parts...)
}

func encryptTo(dst io.Writer, r age.Recipient, parts ...[]byte) error {
	w, err := age.Encrypt(dst, r)
	if err != nil {
		return fmt.Errorf("agecrypt: opening writer: %w", err)
	}
	for _, part := range parts {
		if _, err := w.Write(part); err != nil {
			return fmt.Errorf("agecrypt: writing plaintext: %w", err)
		}
	}
	if err := w.Close(); err != nil {
		return fmt.Errorf("agecrypt: closing writer: %w", err)
	}
	return nil
}

const (
	// headerRoom is more than the header of a file for one X25519
	// recipient takes: the version line, the recipient stanza and the MAC
	// line come to 200 bytes.
	headerRoom = 256
	// The payload: a 16-byte nonce, then the plaintext in chunks of 64 KiB,
	// each sealed with a 16-byte tag. There is always a last chunk, which
	// may be empty.
	nonceSize = 16
	chunkSize = 64 << 10
	tagSize   = 16
)

// CiphertextSize is room enough for the encryption of n bytes to one
// recipient. It is a few bytes over, never under.
func CiphertextSize(n int) int {
	return headerRoom + nonceSize + n + (n/chunkSize+1)*tagSize
}
