package endpoint

import "errors"

var (
	ErrInvalidName      = errors.New("endpoint: invalid name")
	ErrInvalidURL       = errors.New("endpoint: invalid url")
	ErrInvalidFormat    = errors.New("endpoint: invalid format")
	ErrInvalidRecipient = errors.New("endpoint: invalid age recipient")
	// ErrKeyRequired: encryption is on and no recipient was given. The
	// schema refuses this too; this is the readable half of the same rule.
	ErrKeyRequired = errors.New("endpoint: an age recipient is required unless encryption is disabled")
	// ErrNotVerified: an explicit verification attempt did not succeed.
	ErrNotVerified = errors.New("endpoint: endpoint did not complete verification")
)
