// Package inbox owns stored mail: what an inbox is, what may be deposited
// into one, how a reader waits for a message, and when mail expires.
//
// Mail in an inbox is stored encrypted to a key only its owner holds; we
// cannot decrypt what we store. This package only ever sees ciphertext:
// encrypting is the depositor's job and decrypting is the reader's.
package inbox

import (
	"context"
	"time"
)

// CiphertextMagic is how every binary age file begins.
const CiphertextMagic = "age-encryption.org/v1\n"

// Inbox is a named place mail is stored, belonging to one user.
type Inbox struct {
	ID     string
	UserID string
	Name   string
	// AgeRecipient is the public key all of the inbox's mail is encrypted to.
	AgeRecipient string

	LastSeq  int64 // highest seq ever allocated; 0 for a new inbox
	Messages int   // messages currently held
	Bytes    int64 // ciphertext bytes currently held

	CreatedAt time.Time
	UpdatedAt time.Time
}

// Message is one stored message.
type Message struct {
	InboxID    string
	Seq        int64
	Recipient  string
	ReceivedAt time.Time
	Size       int    // of the ciphertext
	Ciphertext []byte // nil in a listing
}

// Deposit is a message to store.
type Deposit struct {
	InboxID   string
	Recipient string
	// IdempotencyKey is 64 lowercase hex characters. A retransmitted message
	// carries the same key and is stored once.
	IdempotencyKey string
	ReceivedAt     time.Time // zero or in the future means now
	Ciphertext     []byte
}

// Query selects messages from one inbox.
type Query struct {
	Since int64  // only messages with a higher seq
	To    string // "" = any recipient
	Limit int
}

// Limits bounds what one inbox may hold.
type Limits struct {
	MaxMessages int
	MaxBytes    int64
}

// Repository is the persistence this package needs. Every method taking a
// userID enforces ownership itself and returns ErrNotFound on a mismatch.
type Repository interface {
	Create(ctx context.Context, userID, name, ageRecipient string, maxPerUser int) (Inbox, error) // ErrNameTaken, ErrTooManyInboxes
	List(ctx context.Context, userID string) ([]Inbox, error)
	Get(ctx context.Context, userID, id string) (Inbox, error) // ErrNotFound
	Delete(ctx context.Context, userID, id string) error       // ErrNotFound

	// Deposit stores d or reports that the same (inbox, idempotency key) is
	// already stored (stored=false, err=nil). ErrNotFound, ErrFull. It takes
	// no userID: it is called from the delivery path, which has none.
	Deposit(ctx context.Context, d Deposit, lim Limits) (stored bool, err error)

	// ListMessages returns metadata only, seq > q.Since, ascending. ErrNotFound.
	ListMessages(ctx context.Context, userID, inboxID string, q Query) ([]Message, error)
	GetMessage(ctx context.Context, userID, inboxID string, seq int64) (Message, error) // ErrNotFound
	DeleteMessage(ctx context.Context, userID, inboxID string, seq int64) error         // ErrNotFound

	// DeleteExpired deletes every message received before before, in any
	// inbox, and returns how many there were.
	DeleteExpired(ctx context.Context, before time.Time) (int64, error)
}
