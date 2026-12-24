// Package endpoint owns the lifecycle of an HTTP delivery endpoint: what one
// is, how it proves it wants mail, and what is remembered about its health.
//
// It deliberately does not own delivery. Posting a message is
// forward.Poster's job, and the two are kept apart so that the SMTP hot path
// depends on nothing in here.
package endpoint

import (
	"context"
	"errors"
	"time"
)

// The two states an endpoint can be in. There is no "disabled": an endpoint
// the customer does not want is deleted, and a failing one is never disabled
// automatically (see the migration comment on the health columns).
const (
	StatePending  = "pending"
	StateVerified = "verified"
)

// The two payload formats.
const (
	FormatRaw  = "raw"
	FormatJSON = "json"
)

// MaxPerAddress bounds how many endpoints one address may post to, the same
// way routing.MaxDestinations bounds its forwarding fan-out.
const MaxPerAddress = 3

var (
	ErrNotFound  = errors.New("endpoint: not found")
	ErrNameTaken = errors.New("endpoint: name already used")
)

// Endpoint is one HTTP destination belonging to a user.
type Endpoint struct {
	ID     string
	UserID string
	Name   string
	URL    string
	// AgeRecipient is "" exactly when Encrypt is false.
	AgeRecipient string
	Encrypt      bool
	Format       string

	State       string
	VerifyToken string
	VerifiedAt  *time.Time

	ConsecutiveFailures int
	LastSuccessAt       *time.Time
	LastFailureAt       *time.Time
	LastError           string

	CreatedAt time.Time
	UpdatedAt time.Time
}

// Repository is the persistence this package needs. Every method taking a
// userID enforces ownership itself and returns ErrNotFound on a mismatch,
// matching routing.Repository's contract.
type Repository interface {
	Create(ctx context.Context, e Endpoint) (Endpoint, error) // ErrNameTaken
	List(ctx context.Context, userID string) ([]Endpoint, error)
	Get(ctx context.Context, userID, id string) (Endpoint, error)         // ErrNotFound
	GetByName(ctx context.Context, userID, name string) (Endpoint, error) // ErrNotFound
	// Update replaces the mutable configuration. state and verifyToken are
	// set together because changing the URL must reset both.
	Update(ctx context.Context, userID, id string, e Endpoint) (Endpoint, error) // ErrNotFound
	Delete(ctx context.Context, userID, id string) error                         // ErrNotFound
	SetState(ctx context.Context, id, state string, verifiedAt *time.Time) error

	// RecordOutcome updates the health columns. It takes no userID: it is
	// called from the delivery path, which has an endpoint id and no user
	// context, and it can only ever touch the health columns.
	RecordOutcome(ctx context.Context, id string, ok bool, reason string, at time.Time) error
}

// Attaching endpoints to an address is deliberately NOT part of this
// interface. An address's endpoint set is written by domain/routing, inside
// the same transaction as the address row, because "an address must have at
// least one sink" spans both tables and cannot be upheld by two independent
// writes. A second entry point here would be a second implementation of that
// ownership check with no caller to keep it honest.
