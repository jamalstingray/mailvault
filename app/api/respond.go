package api

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/mailvault/mailvault/domain/account"
	"github.com/mailvault/mailvault/domain/endpoint"
	"github.com/mailvault/mailvault/domain/inbox"
	"github.com/mailvault/mailvault/domain/routing"
)

// Stable error codes. They are part of the API contract: clients branch on
// them, so they must not change with the wording of a message.
const (
	codeValidation         = "validation"
	codeUnauthorized       = "unauthorized"
	codeForbidden          = "forbidden"
	codeNotFound           = "not_found"
	codeMethodNotAllowed   = "method_not_allowed"
	codeConflict           = "conflict"
	codeVerificationFailed = "verification_failed"
	codeDNSUnavailable     = "dns_unavailable"
	codeInternal           = "internal"
	codeTooManyRequests    = "too_many_requests"
	codeTooLarge           = "too_large"
	codeInboxFull          = "inbox_full"

	// codeDomainContested is answered in two places. To POST
	// /v1/domains/{id}/verify it means the caller's record is published
	// and the holder's is gone, but the domain does not change hands until
	// the time in the message. To the internal resolve route it means the
	// domain's mail is held meanwhile. An smtp role built before the code
	// existed reads it as a failure to resolve and defers too.
	codeDomainContested = "domain_contested"

	// codeLastKey is its own code, not codeConflict: a client has to be able
	// to tell "this would lock the account" from any other 409 before it
	// decides to repeat the request with force.
	codeLastKey = "last_key"

	// codeEndpointNotVerified is its own code, distinct from
	// codeVerificationFailed above: that one means a domain's TXT record
	// was not found, this one means an HTTP endpoint did not answer its
	// challenge. Conflating the two would make a client's retry logic guess
	// which kind of "not verified" it got.
	codeEndpointNotVerified = "endpoint_not_verified"

	// The four outcomes below belong to GET /internal/v1/resolve only — the
	// SMTP role's recipient lookup, never the public API. They deliberately
	// do not go through mapError's switch: that switch is documented as
	// listing every sentinel domain/account and domain/routing export, and
	// folding domain/forward's sentinels into it would make an unrelated
	// public endpoint one wrapped error away from returning
	// "domain_not_verified" by accident. handlers_internal.go matches them
	// directly instead.
	codeDomainNotFound    = "domain_not_found"
	codeDomainNotVerified = "domain_not_verified"
	codeRecipientNotFound = "recipient_not_found"
	// codeCapabilityRequired: the route has an inbox and the caller did not
	// declare that it can deposit into one. See handler.resolve.
	codeCapabilityRequired = "capability_required"
)

// msgUnauthorized is the only message any authentication failure produces.
// Missing header, malformed header, unknown key and revoked key must be
// indistinguishable, or the response shape becomes an oracle for which keys
// exist. requireInternalToken reuses it too, so the internal route's 401 is
// byte-identical to the account path's.
const msgUnauthorized = "a valid API key is required"

// msgInternal is deliberately content-free: internal error text can name
// hosts, queries and rows, none of which belong in a response body.
const msgInternal = "internal server error"

// msgDomainNotFound, msgDomainNotVerified, msgRecipientNotFound and
// msgCapabilityRequired are fixed strings for the same reason msgInternal is:
// the query that produced them is an attacker-supplied domain and local part
// from RCPT TO on the SMTP side, and a message built from err.Error() could
// echo it straight back.
const (
	msgDomainNotFound     = "the domain is not configured on this host"
	msgDomainNotVerified  = "the domain is not verified"
	msgRecipientNotFound  = "the recipient does not exist"
	msgDomainContested    = "who holds the domain is being settled: its mail is held"
	msgCapabilityRequired = "the recipient has an inbox, which this caller did not declare it can deposit into"
)

// errorResponse is the one error envelope this API ever emits.
type errorResponse struct {
	Error   string `json:"error"`
	Message string `json:"message"`
}

// writeJSON encodes v as the response body. An encoding failure after the
// header is written can't be reported to the client, so it is dropped: the
// truncated body is the signal.
func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	if v == nil {
		return
	}
	_ = json.NewEncoder(w).Encode(v)
}

// writeError emits the error envelope.
func writeError(w http.ResponseWriter, status int, code, msg string) {
	writeJSON(w, status, errorResponse{Error: code, Message: msg})
}

// mapError translates a domain sentinel into its HTTP status, stable code
// and client-facing message. Every sentinel exported by domain/account,
// domain/routing, domain/endpoint and domain/inbox is listed here; anything else is a bug or an infrastructure
// failure and becomes a generic 500, with the caller logging the real error.
//
// The messages are fixed strings rather than err.Error(): the domain wraps
// several sentinels with the offending input (`ErrInvalidDestination: "x"`),
// and echoing that back would leak whatever the layer below chose to put in
// an error string.
func mapError(err error) (status int, code, msg string) {
	switch {
	// account
	case errors.Is(err, account.ErrInvalidEmail):
		return http.StatusBadRequest, codeValidation, "email is not a valid address"
	case errors.Is(err, account.ErrEmailTaken):
		return http.StatusConflict, codeConflict, "email is already registered"
	case errors.Is(err, account.ErrKeyNotFound):
		return http.StatusNotFound, codeNotFound, "api key not found"
	case errors.Is(err, account.ErrUnauthorized):
		return http.StatusUnauthorized, codeUnauthorized, msgUnauthorized
	case errors.Is(err, account.ErrLastKey):
		return http.StatusConflict, codeLastKey,
			"this is the account's last API key: revoking it leaves no way to sign in. Create another key first, or repeat the request with ?force=true to revoke it anyway"
	case errors.Is(err, account.ErrInvalidKeyName):
		return http.StatusBadRequest, codeValidation, "name must be 1-100 characters, none of them a control character"

	// routing
	case errors.Is(err, routing.ErrNotFound):
		return http.StatusNotFound, codeNotFound, "the requested resource was not found"
	case errors.Is(err, routing.ErrInvalidDomain):
		return http.StatusBadRequest, codeValidation, "domain is not a valid domain name"
	case errors.Is(err, routing.ErrDomainTaken):
		return http.StatusConflict, codeConflict, "domain is already registered"
	case errors.Is(err, routing.ErrAddressTaken):
		return http.StatusConflict, codeConflict, "an address with that local part already exists on this domain"
	case errors.Is(err, routing.ErrInvalidLocalPart):
		return http.StatusBadRequest, codeValidation, "local part is not a valid mailbox name"
	case errors.Is(err, routing.ErrInvalidDestination):
		return http.StatusBadRequest, codeValidation, "each destination must be a valid email address"
	case errors.Is(err, routing.ErrNoDestinations):
		return http.StatusBadRequest, codeValidation, "at least one destination is required"
	case errors.Is(err, routing.ErrTooManyDestinations):
		return http.StatusBadRequest, codeValidation, fmt.Sprintf("at most %d destinations are allowed", routing.MaxDestinations)
	case errors.Is(err, routing.ErrNoSinks):
		return http.StatusBadRequest, codeValidation, "an address needs at least one destination, endpoint or inbox"
	case errors.Is(err, routing.ErrCatchAllDestinations):
		return http.StatusBadRequest, codeValidation, "a catch-all delivers to endpoints and inboxes only: attach an endpoint or an inbox instead of destinations"
	case errors.Is(err, routing.ErrTooManyEndpoints):
		return http.StatusBadRequest, codeValidation, fmt.Sprintf("at most %d endpoints are allowed", routing.MaxEndpoints)
	case errors.Is(err, routing.ErrDestinationLoop):
		return http.StatusBadRequest, codeValidation, "a destination on a domain you host would create a mail loop"
	case errors.Is(err, routing.ErrVersionMismatch):
		return http.StatusConflict, codeConflict, "the address was changed since it was read: read it again and retry"
	case errors.Is(err, routing.ErrVerificationFailed):
		return http.StatusUnprocessableEntity, codeVerificationFailed, "the verification TXT record was not found"
	case errors.Is(err, routing.ErrDomainContested):
		return http.StatusConflict, codeDomainContested, contestedMessage(err)
	case errors.Is(err, routing.ErrDNSUnavailable):
		return http.StatusServiceUnavailable, codeDNSUnavailable, "dns lookup is temporarily unavailable, try again shortly"

	// endpoint
	case errors.Is(err, endpoint.ErrNotFound):
		return http.StatusNotFound, codeNotFound, "endpoint not found"
	case errors.Is(err, endpoint.ErrNameTaken):
		return http.StatusConflict, codeConflict, "an endpoint with that name already exists"
	case errors.Is(err, endpoint.ErrInvalidName):
		return http.StatusBadRequest, codeValidation, "name must be 1-64 characters of letters, digits, - and _"
	case errors.Is(err, endpoint.ErrInvalidURL):
		return http.StatusBadRequest, codeValidation, "url must be a valid address this server is permitted to reach"
	case errors.Is(err, endpoint.ErrInvalidFormat):
		return http.StatusBadRequest, codeValidation, fmt.Sprintf("format must be %q or %q", endpoint.FormatRaw, endpoint.FormatJSON)
	case errors.Is(err, endpoint.ErrInvalidRecipient):
		return http.StatusBadRequest, codeValidation, "age_recipient is not a valid age public key"
	case errors.Is(err, endpoint.ErrKeyRequired):
		return http.StatusBadRequest, codeValidation, "an age_recipient is required unless encrypt is false"
	case errors.Is(err, endpoint.ErrKeyUnused):
		return http.StatusBadRequest, codeValidation, "age_recipient and encrypt false contradict each other: send encrypt true to encrypt to that key, or leave age_recipient out to post in the clear"
	case errors.Is(err, endpoint.ErrNotVerified):
		// Unlike every message above, this one is NOT a fixed string.
		// endpoint.UseCase.Verify wraps the challenge's transport failure so
		// the operator who just asked "verify this" can see why it did not,
		// and that failure text can legitimately embed the endpoint's own
		// URL — which is exactly the address the caller supplied and is
		// asking about. It must never reach a server log instead (see
		// handlers_internal.go's logOutcome for the same discipline applied
		// to a URL that is NOT the caller's own).
		return http.StatusUnprocessableEntity, codeEndpointNotVerified, err.Error()
	case errors.Is(err, endpoint.ErrVersionMismatch):
		return http.StatusConflict, codeConflict, "the endpoint was changed since it was read: read it again and retry"
	case errors.Is(err, endpoint.ErrVerificationStale):
		return http.StatusConflict, codeConflict, "the endpoint was changed while it was being verified: verify it again"

	// inbox. ErrInvalidRecipient wraps a validator message that quotes what
	// the caller submitted, which may be a secret key: fixed text only.
	case errors.Is(err, inbox.ErrNotFound):
		return http.StatusNotFound, codeNotFound, "the requested resource was not found"
	case errors.Is(err, inbox.ErrNameTaken):
		return http.StatusConflict, codeConflict, "an inbox with that name already exists"
	case errors.Is(err, inbox.ErrInvalidName):
		return http.StatusBadRequest, codeValidation, "name must be 1-64 characters of letters, digits, - and _"
	case errors.Is(err, inbox.ErrInvalidRecipient):
		return http.StatusBadRequest, codeValidation, "age_recipient is not a valid age public key"
	case errors.Is(err, inbox.ErrInvalidAddress):
		return http.StatusBadRequest, codeValidation, "to is not a valid email address"
	case errors.Is(err, inbox.ErrInvalidDeposit):
		return http.StatusBadRequest, codeValidation, "the deposit is malformed"
	case errors.Is(err, inbox.ErrNotCiphertext):
		return http.StatusBadRequest, codeValidation, "the message is not age ciphertext"
	case errors.Is(err, inbox.ErrTooManyInboxes):
		return http.StatusBadRequest, codeValidation, "this account already has as many inboxes as it may"
	case errors.Is(err, inbox.ErrTooManyWaits):
		return http.StatusTooManyRequests, codeTooManyRequests, "too many concurrent waits: retry when one has ended"
	case errors.Is(err, inbox.ErrTooLarge):
		return http.StatusRequestEntityTooLarge, codeTooLarge, "the message is too large"
	case errors.Is(err, inbox.ErrFull):
		return http.StatusConflict, codeInboxFull, "the inbox is full"

	default:
		return http.StatusInternalServerError, codeInternal, msgInternal
	}
}

// contestedMessage says what a caller whose claim opened or met a contest
// needs to do next, and when. The time is the only part taken from the error,
// and it is one the caller is entitled to: it is their own claim's contest.
func contestedMessage(err error) string {
	const what = "your TXT record was found, but another account holds this domain and its record is missing"
	var contested *routing.ContestedError
	if !errors.As(err, &contested) {
		return what + ": verify again later"
	}
	return fmt.Sprintf("%s: keep your record published and verify again after %s; if theirs is still missing then, the domain becomes yours",
		what, contested.Until.UTC().Format(time.RFC3339))
}
