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
	Name         string `json:"name"`
	URL          string `json:"url"`
	AgeRecipient string `json:"age_recipient"`
	Encrypt      bool   `json:"encrypt"`
	Format       string `json:"format"`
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

// UpdateEndpoint replaces an endpoint's configuration. Changing the URL
// resets verification.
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

// VerifyEndpoint re-runs the verification handshake.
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
