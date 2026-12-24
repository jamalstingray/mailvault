// Package inboxcrypt creates inbox keys and opens inbox mail, on the client.
//
// It is the only place in this repository that decrypts. The server stores
// ciphertext and holds no key that opens it, so the daemon (cmd/mailvaultd)
// must never import this package; a test there fails if it does.
package inboxcrypt

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"filippo.io/age"
)

// ErrWrongKey is Decrypt's answer to an identity the message was not
// encrypted to.
var ErrWrongKey = errors.New("inboxcrypt: this identity does not decrypt the message")

// errBadIdentity is fixed text: the parser's own error can quote its input,
// which is a secret key or close to one.
var errBadIdentity = errors.New("inboxcrypt: not an age X25519 secret key")

// errBadRecipient is fixed text for the reason errBadIdentity is: what was
// passed as a recipient may be a secret key.
var errBadRecipient = errors.New("inboxcrypt: not an age X25519 recipient")

// ValidateRecipient accepts exactly one "age1..." public key, with any
// surrounding whitespace. A caller can check a value with it before sending it
// anywhere, so that nothing but a public key leaves the machine.
func ValidateRecipient(s string) error {
	if _, err := age.ParseX25519Recipient(strings.TrimSpace(s)); err != nil {
		return errBadRecipient
	}
	return nil
}

// NewIdentity generates a key pair: the secret "AGE-SECRET-KEY-1..." identity
// to keep, and the public "age1..." recipient to give an inbox.
func NewIdentity() (identity, recipient string, err error) {
	id, err := age.GenerateX25519Identity()
	if err != nil {
		return "", "", fmt.Errorf("inboxcrypt: generating identity: %w", err)
	}
	return id.String(), id.Recipient().String(), nil
}

func parseIdentity(identity string) (*age.X25519Identity, error) {
	id, err := age.ParseX25519Identity(identity)
	if err != nil {
		return nil, errBadIdentity
	}
	return id, nil
}

// Recipient returns the public key of identity.
func Recipient(identity string) (string, error) {
	id, err := parseIdentity(identity)
	if err != nil {
		return "", err
	}
	return id.Recipient().String(), nil
}

// FormatIdentityFile renders a key file in the layout age-keygen writes, so
// the age tools read it too.
func FormatIdentityFile(identity, recipient string, created time.Time) []byte {
	return fmt.Appendf(nil, "# created: %s\n# public key: %s\n%s\n",
		created.Format(time.RFC3339), recipient, identity)
}

// ParseIdentityFile returns the identity in a key file: its first line that is
// neither blank nor a comment.
func ParseIdentityFile(data []byte) (identity string, err error) {
	for line := range strings.Lines(string(data)) {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if _, err := parseIdentity(line); err != nil {
			return "", err
		}
		return line, nil
	}
	return "", errors.New("inboxcrypt: the identity file holds no identity")
}

// Decrypt opens a binary age file with identity. On any error the returned
// plaintext is nil, never a prefix of the message.
func Decrypt(ciphertext []byte, identity string) (plaintext []byte, err error) {
	id, err := parseIdentity(identity)
	if err != nil {
		return nil, err
	}
	r, err := age.Decrypt(bytes.NewReader(ciphertext), id)
	if err != nil {
		var noMatch *age.NoIdentityMatchError
		if errors.As(err, &noMatch) {
			return nil, ErrWrongKey
		}
		return nil, fmt.Errorf("inboxcrypt: opening message: %w", err)
	}
	plaintext, err = io.ReadAll(r)
	if err != nil {
		return nil, fmt.Errorf("inboxcrypt: decrypting message: %w", err)
	}
	return plaintext, nil
}

// Address is one mailbox in a message header.
type Address struct {
	Name    string `json:"name"`
	Address string `json:"address"`
}

// Payload is what an inbox message decrypts to: the "json" format of
// docs/webhooks.md §2, less the fields no client reads.
type Payload struct {
	DeliveryID  string `json:"delivery_id"`
	ReceivedAt  string `json:"received_at"`
	Recipient   string `json:"recipient"`
	ViaCatchAll bool   `json:"via_catch_all"`
	Envelope    struct {
		MailFrom string `json:"mail_from"`
		Helo     string `json:"helo"`
		RemoteIP string `json:"remote_ip"`
	} `json:"envelope"`
	Message struct {
		MessageID string    `json:"message_id"`
		From      []Address `json:"from"`
		Subject   string    `json:"subject"`
		Date      string    `json:"date"`
		TextBody  string    `json:"text_body"`
		HTMLBody  string    `json:"html_body"`
	} `json:"message"`
	Authentication struct {
		Action string `json:"action"`
	} `json:"authentication"`
}

// Parse reads a decrypted message.
func Parse(plaintext []byte) (Payload, error) {
	var p Payload
	if err := json.Unmarshal(plaintext, &p); err != nil {
		return Payload{}, fmt.Errorf("inboxcrypt: parsing message: %w", err)
	}
	return p, nil
}
