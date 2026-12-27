package mailvault

import (
	"context"
	"net/http"
	"net/url"
	"time"
)

// Endpoint is an HTTP delivery target.
type Endpoint struct {
	ID           string     `json:"id"`
	Name         string     `json:"name"`
	URL          string     `json:"url"`
	AgeRecipient string     `json:"age_recipient"`
	Encrypt      bool       `json:"encrypt"`
	Format       string     `json:"format"`
	State        string     `json:"state"`
	VerifiedAt   *time.Time `json:"verified_at"`

	ConsecutiveFailures int        `json:"consecutive_failures"`
	LastSuccessAt       *time.Time `json:"last_success_at"`
	LastFailureAt       *time.Time `json:"last_failure_at"`
	LastError           string     `json:"last_error"`

	// Version counts edits to the configuration (URL, key, encryption,
	// format). Deliveries and verification do not advance it. Pass it back
	// as AddEndpointInput.Version when updating.
	Version int64 `json:"version"`

	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

// Verified reports whether this endpoint may receive mail.
func (e Endpoint) Verified() bool { return e.State == "verified" }

// SigningKey is one published webhook-signature verification key.
type SigningKey struct {
	ID        string `json:"id"`
	Alg       string `json:"alg"`
	PublicKey string `json:"public_key"`
}

// AddEndpointInput is the mutable configuration of an endpoint.
type AddEndpointInput struct {
	Name string `json:"name"`
	URL  string `json:"url"`
	// AgeRecipient is the age public key (age1...) the payload is encrypted
	// to. Empty when Encrypt is false.
	AgeRecipient string `json:"age_recipient"`
	// Encrypt says whether the payload is encrypted to AgeRecipient before
	// it leaves the server, and it has to be said: new(true) with a key, or
	// new(false) to have mail posted in the clear, signed but readable by
	// anything that can see the request.
	//
	// It is a pointer because the zero value of a bool is false. Left nil,
	// the field is not sent and the server refuses the request, so that a
	// forgotten field never turns encryption off. The server also refuses
	// the two combinations that contradict themselves: true with no key,
	// and false with one.
	Encrypt *bool  `json:"encrypt,omitempty"`
	Format  string `json:"format"`

	// Version applies to UpdateEndpoint only: the Endpoint.Version the edit
	// was based on. If the endpoint has been edited since, the update fails
	// with an *Error whose Code is CodeConflict and nothing is written. Left
	// zero, the update replaces whatever is stored.
	//
	// Set it whenever the input was built from an Endpoint that was read:
	// UpdateEndpoint replaces the whole configuration, so sending back
	// fields as they were read undoes any edit made in between.
	Version int64 `json:"version,omitempty"`
}

// ListEndpoints returns every endpoint the caller owns.
func (c *Client) ListEndpoints(ctx context.Context) ([]Endpoint, error) {
	var out []Endpoint
	if err := c.do(ctx, request{method: http.MethodGet, path: "/v1/endpoints"}, &out); err != nil {
		return nil, err
	}
	return out, nil
}

// AddEndpoint creates an endpoint and attempts verification immediately. A
// returned endpoint in state "pending" means it was created but did not
// answer the challenge; call VerifyEndpoint to retry.
func (c *Client) AddEndpoint(ctx context.Context, in AddEndpointInput) (Endpoint, error) {
	in.Version = 0 // nothing to be based on yet, and the route refuses the field
	var out Endpoint
	err := c.do(ctx, request{method: http.MethodPost, path: "/v1/endpoints", body: in}, &out)
	if err != nil {
		return Endpoint{}, err
	}
	return out, nil
}

// GetEndpoint returns one endpoint by id.
func (c *Client) GetEndpoint(ctx context.Context, id string) (Endpoint, error) {
	var out Endpoint
	err := c.do(ctx, request{method: http.MethodGet, path: "/v1/endpoints/" + url.PathEscape(id)}, &out)
	if err != nil {
		return Endpoint{}, err
	}
	return out, nil
}

// UpdateEndpoint replaces an endpoint's whole configuration. Changing the
// URL resets verification. Set in.Version to the version that was read to
// have the update refused, with CodeConflict, if the endpoint was edited in
// the meantime; see AddEndpointInput.Version.
func (c *Client) UpdateEndpoint(ctx context.Context, id string, in AddEndpointInput) (Endpoint, error) {
	var out Endpoint
	err := c.do(ctx, request{
		method: http.MethodPatch,
		path:   "/v1/endpoints/" + url.PathEscape(id),
		body:   in,
	}, &out)
	if err != nil {
		return Endpoint{}, err
	}
	return out, nil
}

// VerifyEndpoint re-runs the verification handshake. A handshake that fails
// is an *Error with Code CodeEndpointNotVerified (HTTP 422) whose Message
// names what went wrong; the endpoint stays pending.
func (c *Client) VerifyEndpoint(ctx context.Context, id string) (Endpoint, error) {
	var out Endpoint
	err := c.do(ctx, request{
		method: http.MethodPost,
		path:   "/v1/endpoints/" + url.PathEscape(id) + "/verify",
	}, &out)
	if err != nil {
		return Endpoint{}, err
	}
	return out, nil
}

// DeleteEndpoint removes an endpoint and detaches it from every address.
func (c *Client) DeleteEndpoint(ctx context.Context, id string) error {
	return c.do(ctx, request{method: http.MethodDelete, path: "/v1/endpoints/" + url.PathEscape(id)}, nil)
}

// WebhookKeys returns the public keys that verify MailVault's webhook
// signatures. The route is unauthenticated, so this works without an API key.
func (c *Client) WebhookKeys(ctx context.Context) ([]SigningKey, error) {
	var out struct {
		Keys []SigningKey `json:"keys"`
	}
	err := c.do(ctx, request{
		method: http.MethodGet,
		path:   "/.well-known/mailvault-webhook-keys",
		noAuth: true,
	}, &out)
	if err != nil {
		return nil, err
	}
	return out.Keys, nil
}
