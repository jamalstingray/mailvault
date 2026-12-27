package routing

import (
	"errors"
	"time"
)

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
	// ErrDomainContested: the claim's record is published and the holder's
	// is gone, but the domain does not change hands before the contest
	// window has passed. It is always returned as a *ContestedError, which
	// says when.
	ErrDomainContested = errors.New("routing: domain is contested")
	// ErrHoldsDomain is Repository.MarkClaim declining to touch a claim
	// that holds its domain. No use case returns it.
	ErrHoldsDomain = errors.New("routing: the claim holds its domain")
	// ErrOutdated is the repository declining a write about a claim's
	// record because the claim has been looked at, or its contest settled,
	// since the answer the write is based on was asked for. DNS answers
	// come back in any order, and one that arrives late must not undo what
	// a later one decided. Nothing was written. No use case returns it.
	ErrOutdated = errors.New("routing: the claim was looked at again since")
	// ErrVersionMismatch: an edit to an address named the version it was
	// based on, and the address has been edited since. Nothing was written.
	ErrVersionMismatch = errors.New("routing: address was changed since it was read")

	// ErrNoSinks: an address must deliver somewhere. The invariant spans
	// several columns and tables (destinations, endpoints, the inbox), so it
	// cannot be a CHECK on one column and lives here. See the 000002
	// migration comment.
	ErrNoSinks          = errors.New("routing: an address needs at least one destination, endpoint or inbox")
	ErrTooManyEndpoints = errors.New("routing: too many endpoints")

	// ErrCatchAllDestinations: a catch-all delivers to endpoints and inboxes
	// only. It accepts every local part anyone invents, and forwarding those to a
	// mailbox relays every guess out of our IPs. The 000003 migration backs
	// this with a CHECK.
	ErrCatchAllDestinations = errors.New("routing: a catch-all delivers to endpoints and inboxes only")
)

// ContestedError is ErrDomainContested with the time the contest can be
// settled: verifying again from then on takes the domain, if the claim's
// record is still published and the holder's is still gone.
type ContestedError struct {
	Until time.Time
}

func (e *ContestedError) Error() string {
	return ErrDomainContested.Error() + " until " + e.Until.UTC().Format(time.RFC3339)
}

// Is makes errors.Is(err, ErrDomainContested) hold.
func (e *ContestedError) Is(target error) bool { return target == ErrDomainContested }
