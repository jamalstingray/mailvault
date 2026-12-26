package mailvault

import (
	"encoding/json"
	"errors"
	"fmt"
)

// The API's stable error codes. They are part of its contract — clients
// branch on them, so they do not change when a message is reworded.
const (
	CodeValidation         = "validation"
	CodeUnauthorized       = "unauthorized"
	CodeForbidden          = "forbidden"
	CodeNotFound           = "not_found"
	CodeMethodNotAllowed   = "method_not_allowed"
	CodeConflict           = "conflict"
	CodeVerificationFailed = "verification_failed"
	CodeDNSUnavailable     = "dns_unavailable"
	CodeInternal           = "internal"
	CodeTooManyRequests    = "too_many_requests"

	// CodeDomainContested is VerifyDomain finding the caller's record while
	// another account holds the domain and that account's record is gone.
	// The claim is neither verified nor refused: Error.Message says from
	// when verifying again settles it, and the record has to stay published
	// until then. It is not CodeConflict, which here means the holder's
	// record is in place and there is nothing to wait for.
	CodeDomainContested = "domain_contested"

	// CodeLastKey is RevokeKey refusing to revoke the account's only
	// remaining key, which would leave nobody able to sign in to it. It is
	// not CodeConflict, so that it can be told from every other refusal
	// before anyone reaches for ForceRevokeKey.
	CodeLastKey = "last_key"

	// CodeEndpointNotVerified is VerifyEndpoint's failure: the endpoint did
	// not complete the handshake, because it was unreachable, answered
	// outside 2xx or did not echo the challenge token. Error.Message says
	// which. It is deliberately not CodeVerificationFailed, which is a
	// domain's TXT record not being found: the two are waited on, and
	// retried, differently.
	CodeEndpointNotVerified = "endpoint_not_verified"
)

// ErrNoAPIKey is returned before any request is sent when an authenticated
// method is called on a client that has no key. Failing here rather than
// provoking a 401 keeps a configuration mistake distinguishable from a
// rejected credential.
var ErrNoAPIKey = errors.New("mailvault: no api key configured")

// ErrPlainHTTP is what New returns, wrapped with the host, for a base URL
// that would send the API key over plain http to a host other than this
// machine. Use https. WithInsecureHTTP lifts the refusal, and is for a
// connection something else already protects.
var ErrPlainHTTP = errors.New("mailvault: refusing to send an api key over plain http")

// Error is a failure the API reported.
type Error struct {
	StatusCode int
	Code       string
	Message    string
}

func (e *Error) Error() string {
	return fmt.Sprintf("mailvault: %s (%d): %s", e.Code, e.StatusCode, e.Message)
}

// unexpectedResponse is the error for a response this client cannot make
// sense of: a body that is not the documented envelope, or a success body
// that does not decode into the caller's type. The received bytes are
// deliberately not included — the client cannot know what a foreign
// intermediary put there, and a terminal is the wrong place to render an
// untrusted payload.
func unexpectedResponse(status int) *Error {
	return &Error{
		StatusCode: status,
		Code:       CodeInternal,
		Message:    fmt.Sprintf("unexpected response from the server (status %d)", status),
	}
}

// decodeError turns a non-2xx response into an *Error.
//
// If the body parses as the documented envelope with a non-empty error code,
// the error and message from the envelope are returned. Otherwise, the client
// returns a generic unexpected-response error.
func decodeError(status int, body []byte) error {
	var env struct {
		Error   string `json:"error"`
		Message string `json:"message"`
	}
	if err := json.Unmarshal(body, &env); err != nil || env.Error == "" {
		return unexpectedResponse(status)
	}
	return &Error{StatusCode: status, Code: env.Error, Message: env.Message}
}
