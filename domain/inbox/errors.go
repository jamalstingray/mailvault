package inbox

import "errors"

var (
	ErrNotFound         = errors.New("inbox: not found")
	ErrNameTaken        = errors.New("inbox: name already used")
	ErrInvalidName      = errors.New("inbox: invalid name")
	ErrInvalidRecipient = errors.New("inbox: invalid age recipient")
	ErrTooManyInboxes   = errors.New("inbox: too many inboxes")
	// ErrInvalidAddress: the To filter is not an email address.
	ErrInvalidAddress = errors.New("inbox: invalid address")
	// ErrInvalidDeposit: the envelope of a deposit is malformed.
	ErrInvalidDeposit = errors.New("inbox: invalid deposit")
	// ErrNotCiphertext: a deposit's body is not an age file. Storing it could
	// put plaintext at rest.
	ErrNotCiphertext = errors.New("inbox: message is not age ciphertext")
	ErrTooLarge      = errors.New("inbox: message is too large")
	// ErrFull: the inbox is at its message or byte limit. Temporary: expiry
	// and deletion free space.
	ErrFull = errors.New("inbox: inbox is full")
	// ErrTooManyWaits: the user already holds as many waits as allowed.
	ErrTooManyWaits = errors.New("inbox: too many concurrent waits")
)
