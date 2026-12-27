package mailvault

import (
	"context"
	"net/http"
	"net/url"
	"strconv"
	"strings"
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

// ListDomainsOptions narrows a listing of domains and says which page of it
// to read. A zero field is not sent.
type ListDomainsOptions struct {
	// Name narrows to the claim on exactly this name: one at most.
	Name string
	// Limit is the most domains to return; 0 asks for as many as the server
	// gives in one response. A page may hold fewer than Limit and still not
	// be the last: only DomainPage.NextCursor says.
	Limit int
	// Cursor is the NextCursor of the page before; empty starts at the
	// beginning. Send the same filters with it.
	Cursor string
}

// DomainPage is one page of a listing, oldest claim first. NextCursor is the
// Cursor of the page after it, and is empty on the last page.
type DomainPage struct {
	Domains    []Domain
	NextCursor string
}

// ListDomainsPage returns one page of the domains the caller has claimed.
//
// It always asks for a page by size. The request with no limit is answered
// with the whole list or, once that no longer fits in one response, refused.
func (c *Client) ListDomainsPage(ctx context.Context, o ListDomainsOptions) (DomainPage, error) {
	limit := o.Limit
	if limit == 0 {
		limit = pageLimit
	}
	q := url.Values{"limit": []string{strconv.Itoa(limit)}}
	if o.Name != "" {
		q.Set("name", o.Name)
	}
	if o.Cursor != "" {
		q.Set("cursor", o.Cursor)
	}

	var page DomainPage
	var header http.Header
	req := request{method: http.MethodGet, path: "/v1/domains", query: q, respHeader: &header}
	if err := c.do(ctx, req, &page.Domains); err != nil {
		return DomainPage{}, err
	}
	page.NextCursor = header.Get(nextCursorHeader)
	return page, nil
}

// ListDomains returns every domain the caller has claimed, oldest first,
// reading as many pages as that takes.
//
// The result is the whole list or an error, never part of it. A domain added
// or removed while the pages are read may or may not appear, and every other
// domain appears once.
func (c *Client) ListDomains(ctx context.Context) ([]Domain, error) {
	var all []Domain
	var o ListDomainsOptions
	for {
		page, err := c.ListDomainsPage(ctx, o)
		if err != nil {
			return nil, err
		}
		all = append(all, page.Domains...)
		if page.NextCursor == "" {
			return all, nil
		}
		if len(page.Domains) == 0 || page.NextCursor == o.Cursor {
			return nil, errListingStalled("domains")
		}
		o.Cursor = page.NextCursor
	}
}

// FindDomain returns the caller's claim on a domain name. found is false
// when the caller has not claimed it.
//
// It asks the server for that claim alone, so it costs the same on an
// account of ten domains and of ten thousand.
func (c *Client) FindDomain(ctx context.Context, name string) (d Domain, found bool, err error) {
	// As the server stores a name, so the name sent is the name compared
	// below.
	want := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(name), "."))
	page, err := c.ListDomainsPage(ctx, ListDomainsOptions{Name: want})
	if err != nil {
		return Domain{}, false, err
	}
	// Checked, not assumed: a caller about to verify or remove what this
	// returns must get that domain or none.
	for _, d := range page.Domains {
		if strings.EqualFold(d.Domain, want) {
			return d, true, nil
		}
	}
	return Domain{}, false, nil
}

// errListingStalled is a listing whose server said there is another page
// and then did not move on to it. The reading stops there, for the same
// reason one response is capped: what a broken or replaced server can make
// this client do is bounded.
func errListingStalled(what string) error {
	return &Error{
		StatusCode: http.StatusOK,
		Code:       CodeInternal,
		Message:    "the server's listing of " + what + " does not advance: a page that is not the last brought no new " + what,
	}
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

// ListAddressesOptions narrows a listing of addresses and says which page
// of it to read. A zero field is not sent.
type ListAddressesOptions struct {
	// DomainID narrows to one domain.
	DomainID string
	// LocalPart narrows to the aliases with exactly this local part: one
	// per domain at most.
	LocalPart string
	// CatchAll narrows to catch-alls when true, to aliases when false.
	CatchAll *bool
	// Limit is the most addresses to return; 0 asks for as many as the
	// server gives in one response. A page may hold fewer than Limit and
	// still not be the last: only AddressPage.NextCursor says.
	Limit int
	// Cursor is the NextCursor of the page before; empty starts at the
	// beginning. Send the same filters with it.
	Cursor string
}

// AddressPage is one page of a listing, oldest address first. NextCursor is
// the Cursor of the page after it, and is empty on the last page.
type AddressPage struct {
	Addresses  []Address
	NextCursor string
}

// pageLimit is the page size asked for when the caller names none: the most
// the server gives. The server also ends a page early when the items on it
// are large, so a page is always within what do accepts in one response.
const pageLimit = 1000

// nextCursorHeader is where the server says a listing has another page.
const nextCursorHeader = "Next-Cursor"

// ListAddressesPage returns one page of the caller's addresses.
//
// It always asks for a page by size. The request with no limit is the one
// from before pages existed, which the server answers with the whole list
// or, once that no longer fits in one response, refuses.
func (c *Client) ListAddressesPage(ctx context.Context, o ListAddressesOptions) (AddressPage, error) {
	limit := o.Limit
	if limit == 0 {
		limit = pageLimit
	}
	q := url.Values{"limit": []string{strconv.Itoa(limit)}}
	if o.DomainID != "" {
		q.Set("domain", o.DomainID)
	}
	if o.LocalPart != "" {
		q.Set("local_part", o.LocalPart)
	}
	if o.CatchAll != nil {
		q.Set("catch_all", strconv.FormatBool(*o.CatchAll))
	}
	if o.Cursor != "" {
		q.Set("cursor", o.Cursor)
	}

	var page AddressPage
	var header http.Header
	req := request{method: http.MethodGet, path: "/v1/addresses", query: q, respHeader: &header}
	if err := c.do(ctx, req, &page.Addresses); err != nil {
		return AddressPage{}, err
	}
	page.NextCursor = header.Get(nextCursorHeader)
	return page, nil
}

// ListAddresses returns all of the caller's addresses, oldest first, reading
// as many pages as that takes. An empty domainID means every domain.
//
// The result is the whole list or an error, never part of it. An address
// added or deleted while the pages are read may or may not appear, and every
// other address appears once.
func (c *Client) ListAddresses(ctx context.Context, domainID string) ([]Address, error) {
	var all []Address
	o := ListAddressesOptions{DomainID: domainID}
	for {
		page, err := c.ListAddressesPage(ctx, o)
		if err != nil {
			return nil, err
		}
		all = append(all, page.Addresses...)
		if page.NextCursor == "" {
			return all, nil
		}
		// The loop ends when the server says the list has. A server that
		// is not moving through it would never say so: errListingStalled.
		if len(page.Addresses) == 0 || page.NextCursor == o.Cursor {
			return nil, errListingStalled("addresses")
		}
		o.Cursor = page.NextCursor
	}
}

// FindAddress returns one address of a domain by name: the alias with that
// local part, or the domain's catch-all when localPart is nil. found is
// false when the domain has no such address.
//
// It asks the server for that address alone, so it costs the same on a
// domain of ten addresses and of ten thousand.
func (c *Client) FindAddress(ctx context.Context, domainID string, localPart *string) (a Address, found bool, err error) {
	o := ListAddressesOptions{DomainID: domainID}
	var want string
	if localPart == nil {
		catchAll := true
		o.CatchAll = &catchAll
	} else {
		// As the server stores a local part, so the name sent is the name
		// compared below.
		want = strings.ToLower(strings.TrimSpace(*localPart))
		o.LocalPart = want
	}

	page, err := c.ListAddressesPage(ctx, o)
	if err != nil {
		return Address{}, false, err
	}
	// Checked, not assumed. A server from before these filters existed
	// ignores them and answers with every address of the domain, and the
	// first of those is not the one asked for: a caller about to edit or
	// delete what this returns must get that address or none.
	for _, a := range page.Addresses {
		switch {
		case localPart == nil && a.LocalPart == nil:
			return a, true, nil
		case localPart != nil && a.LocalPart != nil && strings.EqualFold(*a.LocalPart, want):
			return a, true, nil
		}
	}
	return Address{}, false, nil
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
