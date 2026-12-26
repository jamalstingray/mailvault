package forward

import "errors"

var (
	ErrInvalidAddress    = errors.New("forward: invalid recipient address")
	ErrDomainNotFound    = errors.New("forward: domain not configured")
	ErrDomainNotVerified = errors.New("forward: domain not verified")
	// ErrDomainContested: the domain is verified, but another account has
	// proved its own record while the holder's is gone, and who holds the
	// domain is not settled yet. Until it is, mail for it is delivered to
	// nobody: the sender is asked to try again.
	ErrDomainContested = errors.New("forward: domain is contested")
	// ErrRecipientNotFound covers an unknown local part with no catch-all AND
	// a disabled alias: the SMTP reply must not distinguish the two.
	ErrRecipientNotFound = errors.New("forward: recipient not found")
	// ErrNoLiveSink: the address exists but has no destination, no verified
	// endpoint and no inbox. Temporary: a pending endpoint is a normal,
	// retryable state, and a deleted inbox is fixed by the address's owner.
	// The SMTP layer has no case for it and answers 451 through its default
	// branch, which is the intended reply.
	ErrNoLiveSink = errors.New("forward: recipient has no live sink")
	// ErrTooManyHops is the loop guard (RFC 5321 §6.3): more than MaxReceived
	// Received: header fields. Permanent — the message will loop again.
	ErrTooManyHops = errors.New("forward: too many Received headers")
	// ErrRelayTemporary: the relay could not be reached, or refused with 4xx.
	ErrRelayTemporary = errors.New("forward: relay temporary failure")
	// ErrRelayPermanent: the relay refused at least one destination with 5xx.
	ErrRelayPermanent = errors.New("forward: relay permanent failure")
	// ErrPostTemporary: at least one endpoint could not be reached, or
	// replied with something other than 2xx or 410; or at least one inbox
	// could not store the message now (it is full, gone, or its storage is
	// unavailable). Also returned when an address has no live sink at all.
	ErrPostTemporary = errors.New("forward: endpoint or inbox temporary failure")
	// ErrPostPermanent: an endpoint replied 410 Gone, the payload could not
	// be built for an endpoint or an inbox, the message is too large for an
	// inbox, or endpoints or inboxes are configured with no poster or
	// depositor wired.
	ErrPostPermanent = errors.New("forward: endpoint or inbox permanent failure")
)
