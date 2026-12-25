package mailvault

import (
	"context"
	"net/http"
	"net/url"
)

type addDomainRequest struct {
	Domain string `json:"domain"`
}

type addAddressRequest struct {
	DomainID string `json:"domain_id"`
	// LocalPart has no omitempty: a catch-all is an explicit null, and an
	// omitted field would be a validation error rather than a catch-all.
	LocalPart    *string  `json:"local_part"`
	Destinations []string `json:"destinations"`
	EndpointIDs  []string `json:"endpoint_ids"`
	InboxID      *string  `json:"inbox_id"`
}

type updateAddressRequest struct {
	Destinations []string `json:"destinations"`
	EndpointIDs  []string `json:"endpoint_ids"`
	InboxID      *string  `json:"inbox_id"`
	// Enabled has no omitempty for the same reason: the API rejects a body
	// that omits it, because PUT replaces the alias wholesale.
	Enabled bool `json:"enabled"`
	// Version is omitted when unset: the API refuses fields it does not
	// document, so a server that predates it would reject "version":0.
	Version int64 `json:"version,omitempty"`
}

// UpdateAddressOption adjusts one UpdateAddress call.
type UpdateAddressOption func(*updateAddressRequest)

// IfAddressVersion makes an UpdateAddress conditional on the address still
// being at version, the Address.Version of the address the edit was based
// on. If it has been edited since, the update fails with an *Error whose
// Code is CodeConflict and nothing is written.
//
// Use it whenever the arguments were built from an Address that was read:
// UpdateAddress replaces the whole alias, so sending back what was read
// undoes any edit made in between.
func IfAddressVersion(version int64) UpdateAddressOption {
	return func(req *updateAddressRequest) { req.Version = version }
}

// ListDomains returns every domain the caller has claimed.
func (c *Client) ListDomains(ctx context.Context) ([]Domain, error) {
	var out []Domain
	if err := c.do(ctx, request{method: http.MethodGet, path: "/v1/domains"}, &out); err != nil {
		return nil, err
	}
	return out, nil
}

// AddDomain claims a domain. The returned Domain carries the TXT record that
// proves ownership, in its DNS field.
func (c *Client) AddDomain(ctx context.Context, domain string) (Domain, error) {
	var out Domain
	err := c.do(ctx, request{
		method: http.MethodPost,
		path:   "/v1/domains",
		body:   addDomainRequest{Domain: domain},
	}, &out)
	if err != nil {
		return Domain{}, err
	}
	return out, nil
}

// GetDomain returns one claimed domain by id.
func (c *Client) GetDomain(ctx context.Context, id string) (Domain, error) {
	var out Domain
	err := c.do(ctx, request{method: http.MethodGet, path: "/v1/domains/" + url.PathEscape(id)}, &out)
	if err != nil {
		return Domain{}, err
	}
	return out, nil
}

// VerifyDomain re-checks the domain's TXT record and returns its new state.
// A missing record is CodeVerificationFailed; an unreachable resolver is
// CodeDNSUnavailable, and only the first says anything about the domain.
func (c *Client) VerifyDomain(ctx context.Context, id string) (Domain, error) {
	var out Domain
	err := c.do(ctx, request{
		method: http.MethodPost,
		path:   "/v1/domains/" + url.PathEscape(id) + "/verify",
	}, &out)
	if err != nil {
		return Domain{}, err
	}
	return out, nil
}

// DeleteDomain removes a domain and every address under it.
func (c *Client) DeleteDomain(ctx context.Context, id string) error {
	return c.do(ctx, request{method: http.MethodDelete, path: "/v1/domains/" + url.PathEscape(id)}, nil)
}

// ListAddresses returns the caller's addresses. An empty domainID means every
// domain and sends no filter.
func (c *Client) ListAddresses(ctx context.Context, domainID string) ([]Address, error) {
	req := request{method: http.MethodGet, path: "/v1/addresses"}
	if domainID != "" {
		req.query = url.Values{"domain": []string{domainID}}
	}
	var out []Address
	if err := c.do(ctx, req, &out); err != nil {
		return nil, err
	}
	return out, nil
}

// optionalID is nil for "", which the API reads as none.
func optionalID(id string) *string {
	if id == "" {
		return nil
	}
	return &id
}

// AddAddress creates an alias, or a catch-all when localPart is nil. A
// catch-all delivers to endpoints and inboxes only, so destinations must be
// empty for it. An empty inboxID attaches no inbox.
func (c *Client) AddAddress(ctx context.Context, domainID string, localPart *string, destinations, endpointIDs []string, inboxID string) (Address, error) {
	var out Address
	err := c.do(ctx, request{
		method: http.MethodPost,
		path:   "/v1/addresses",
		body: addAddressRequest{
			DomainID: domainID, LocalPart: localPart,
			Destinations: destinations, EndpointIDs: endpointIDs, InboxID: optionalID(inboxID),
		},
	}, &out)
	if err != nil {
		return Address{}, err
	}
	return out, nil
}

// GetAddress returns one address by id.
func (c *Client) GetAddress(ctx context.Context, id string) (Address, error) {
	var out Address
	err := c.do(ctx, request{method: http.MethodGet, path: "/v1/addresses/" + url.PathEscape(id)}, &out)
	if err != nil {
		return Address{}, err
	}
	return out, nil
}

// UpdateAddress replaces the destination list, endpoint attachments, inbox and
// enabled flag wholesale, so an empty inboxID detaches any inbox. The local part is not editable: changing it would silently
// repoint an address other people already send mail to.
//
// Without options it replaces whatever is stored. Pass IfAddressVersion to
// have it refused instead when the address was edited since it was read.
func (c *Client) UpdateAddress(ctx context.Context, id string, destinations, endpointIDs []string, inboxID string, enabled bool, opts ...UpdateAddressOption) (Address, error) {
	body := updateAddressRequest{
		Destinations: destinations, EndpointIDs: endpointIDs, InboxID: optionalID(inboxID), Enabled: enabled,
	}
	for _, opt := range opts {
		opt(&body)
	}
	var out Address
	err := c.do(ctx, request{
		method: http.MethodPut,
		path:   "/v1/addresses/" + url.PathEscape(id),
		body:   body,
	}, &out)
	if err != nil {
		return Address{}, err
	}
	return out, nil
}

// DeleteAddress removes an address, after which mail to it is rejected.
func (c *Client) DeleteAddress(ctx context.Context, id string) error {
	return c.do(ctx, request{method: http.MethodDelete, path: "/v1/addresses/" + url.PathEscape(id)}, nil)
}
