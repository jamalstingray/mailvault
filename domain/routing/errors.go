package routing

import "errors"

var (
	ErrNotFound            = errors.New("routing: not found")
	ErrInvalidDomain       = errors.New("routing: invalid domain")
	ErrDomainTaken         = errors.New("routing: domain already registered")
	ErrAddressTaken        = errors.New("routing: address already exists")
	ErrInvalidLocalPart    = errors.New("routing: invalid local part")
	ErrInvalidDestination  = errors.New("routing: invalid destination")
	ErrNoDestinations      = errors.New("routing: no destinations")
	ErrTooManyDestinations = errors.New("routing: too many destinations")
	ErrDestinationLoop     = errors.New("routing: destination would create a mail loop")
	ErrVerificationFailed  = errors.New("routing: domain verification failed")
	ErrDNSUnavailable      = errors.New("routing: dns lookup unavailable")
	// ErrVersionMismatch: an edit to an address named the version it was
	// based on, and the address has been edited since. Nothing was written.
	ErrVersionMismatch = errors.New("routing: address was changed since it was read")

	// ErrNoSinks: an address must deliver somewhere. This invariant used to
	// be a CHECK on addresses.destinations; it spans several columns and
	// tables now that endpoints and inboxes exist, so it lives here. See the
	// 000002 migration comment.
	ErrNoSinks          = errors.New("routing: an address needs at least one destination, endpoint or inbox")
	ErrTooManyEndpoints = errors.New("routing: too many endpoints")

	// ErrCatchAllDestinations: a catch-all delivers to endpoints and inboxes
	// only. It accepts every local part anyone invents, and forwarding those to a
	// mailbox relays every guess out of our IPs. The 000003 migration backs
	// this with a CHECK.
	ErrCatchAllDestinations = errors.New("routing: a catch-all delivers to endpoints and inboxes only")
)
