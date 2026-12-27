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
	// ErrKeyUnused: a recipient was given with encryption off. The two say
	// opposite things about what the caller wants, and guessing either way
	// is wrong: dropping the key posts in the clear to someone who sent a
	// key, and using it overrides an explicit "do not encrypt".
	ErrKeyUnused = errors.New("endpoint: an age recipient was given with encryption disabled")
	// ErrNotVerified: an explicit verification attempt did not succeed.
	ErrNotVerified = errors.New("endpoint: endpoint did not complete verification")
	// ErrVerificationStale: a handshake succeeded, but the endpoint's URL
	// was changed while it ran. The answer was about the old URL, so it
	// approves nothing; the current URL stays pending until it is verified
	// itself.
	ErrVerificationStale = errors.New("endpoint: endpoint changed while it was being verified")
	// ErrVersionMismatch: an edit named the version it was based on, and
	// the endpoint has been edited since. Nothing was written.
	ErrVersionMismatch = errors.New("endpoint: endpoint was changed since it was read")
)
