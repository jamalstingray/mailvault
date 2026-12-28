package mailvault

import (
	"context"
	"net/http"
	"net/url"
)

type registerRequest struct {
	Email string `json:"email"`
}

type registerResponse struct {
	User   User   `json:"user"`
	APIKey string `json:"api_key"`
}

type meResponse struct {
	User User `json:"user"`
}

type createKeyRequest struct {
	Name string `json:"name"`
}

// Register creates an account and returns it with the plaintext of its first
// API key — the only copy that will ever exist.
//
// registrationToken is sent as X-Registration-Token, which a deployment may
// require; an empty token omits the header rather than sending it empty, so
// an open deployment sees no header at all.
func (c *Client) Register(ctx context.Context, email, registrationToken string) (User, string, error) {
	req := request{
		method: http.MethodPost,
		path:   "/v1/register",
		body:   registerRequest{Email: email},
		noAuth: true,
	}
	if registrationToken != "" {
		req.header = http.Header{"X-Registration-Token": []string{registrationToken}}
	}

	var out registerResponse
	if err := c.do(ctx, req, &out); err != nil {
		return User{}, "", err
	}
	return out.User, out.APIKey, nil
}

// Me returns the account the configured key belongs to.
func (c *Client) Me(ctx context.Context) (User, error) {
	var out meResponse
	if err := c.do(ctx, request{method: http.MethodGet, path: "/v1/me"}, &out); err != nil {
		return User{}, err
	}
	return out.User, nil
}

// ListKeysOptions says which page of a listing of keys to read. A zero field
// is not sent.
type ListKeysOptions struct {
	// Limit is the most keys to return; 0 asks for as many as the server
	// gives in one response.
	Limit int
	// Cursor is the NextCursor of the page before; empty starts at the
	// beginning.
	Cursor string
}

// KeyPage is one page of a listing, oldest key first. NextCursor is the
// Cursor of the page after it, and is empty on the last page.
type KeyPage struct {
	Keys       []APIKey
	NextCursor string
}

// ListKeysPage returns one page of the caller's non-revoked keys. No
// plaintext is included.
func (c *Client) ListKeysPage(ctx context.Context, o ListKeysOptions) (KeyPage, error) {
	var page KeyPage
	var header http.Header
	req := request{method: http.MethodGet, path: "/v1/keys", query: pageQuery(o.Limit, o.Cursor), respHeader: &header}
	if err := c.do(ctx, req, &page.Keys); err != nil {
		return KeyPage{}, err
	}
	page.NextCursor = header.Get(nextCursorHeader)
	return page, nil
}

// ListKeys returns every non-revoked key of the caller, oldest first,
// reading as many pages as that takes. No plaintext is included.
//
// The result is the whole list or an error, never part of it. A key created
// or revoked while the pages are read may or may not appear, and every other
// key appears once.
func (c *Client) ListKeys(ctx context.Context) ([]APIKey, error) {
	return everyPage(ctx, "keys", func(x APIKey) string { return x.ID }, func(cursor string) ([]APIKey, string, error) {
		page, err := c.ListKeysPage(ctx, ListKeysOptions{Cursor: cursor})
		return page.Keys, page.NextCursor, err
	})
}

// CreateKey mints an additional key. The returned APIKey.Key holds the
// plaintext, which the API will never send again.
func (c *Client) CreateKey(ctx context.Context, name string) (APIKey, error) {
	var out APIKey
	err := c.do(ctx, request{
		method: http.MethodPost,
		path:   "/v1/keys",
		body:   createKeyRequest{Name: name},
	}, &out)
	if err != nil {
		return APIKey{}, err
	}
	return out, nil
}

// RevokeKey revokes one of the caller's keys, including the one in use.
//
// The account's last key is refused, with an *Error whose Code is
// CodeLastKey: an account with no key cannot be signed in to again. Create
// another key first, or use ForceRevokeKey.
func (c *Client) RevokeKey(ctx context.Context, id string) error {
	return c.do(ctx, request{
		method: http.MethodDelete,
		path:   "/v1/keys/" + url.PathEscape(id),
	}, nil)
}

// ForceRevokeKey revokes a key even when it is the account's last. After
// that nobody can sign in to the account, and only whoever operates the
// server can issue it a new key. It exists for a key that has leaked and has
// to stop working now.
func (c *Client) ForceRevokeKey(ctx context.Context, id string) error {
	return c.do(ctx, request{
		method: http.MethodDelete,
		path:   "/v1/keys/" + url.PathEscape(id),
		query:  url.Values{"force": []string{"true"}},
	}, nil)
}
