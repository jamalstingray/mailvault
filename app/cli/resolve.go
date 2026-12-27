package cli

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/mailvault/mailvault/pkg/mailvault"
)

// notFoundf reports a resource this CLI could not resolve locally. It is
// shaped as an *mailvault.Error so it takes the same exit code as a 404 from
// the server: to the caller, "you named something that is not there" is one
// outcome, however it was discovered.
func notFoundf(format string, a ...any) error {
	return &mailvault.Error{
		StatusCode: http.StatusNotFound,
		Code:       mailvault.CodeNotFound,
		Message:    fmt.Sprintf(format, a...),
	}
}

// isUUID reports whether s has the canonical 8-4-4-4-12 hex form the API
// issues for every id. No domain name or email address can take that shape,
// which is what lets a single argument mean either an id or a name.
func isUUID(s string) bool {
	if len(s) != 36 {
		return false
	}
	for i, r := range s {
		switch i {
		case 8, 13, 18, 23:
			if r != '-' {
				return false
			}
		default:
			isHex := (r >= '0' && r <= '9') || (r >= 'a' && r <= 'f') || (r >= 'A' && r <= 'F')
			if !isHex {
				return false
			}
		}
	}
	return true
}

// resolveDomain turns a command argument into a domain. A UUID is used as an
// id directly; anything else is looked up among the caller's domains by
// name, case-insensitively, at the cost of one extra request. It is asked
// for by name, not searched for in the list: an account may hold more
// domains than one response carries.
func resolveDomain(ctx context.Context, c *mailvault.Client, arg string) (mailvault.Domain, error) {
	if isUUID(arg) {
		return c.GetDomain(ctx, arg)
	}

	d, found, err := c.FindDomain(ctx, arg)
	var apiErr *mailvault.Error
	if errors.As(err, &apiErr) && apiErr.Code == mailvault.CodeValidation {
		// The server refused the name as one no domain could have. To the
		// caller that is the same outcome as a name nobody has claimed.
		return mailvault.Domain{}, notFoundf("no such domain: %s", arg)
	}
	if err != nil {
		return mailvault.Domain{}, err
	}
	if !found {
		return mailvault.Domain{}, notFoundf("no such domain: %s", arg)
	}
	return d, nil
}

// resolveEndpoint turns a command argument into an endpoint. A UUID is used
// as an id directly; anything else is the name of one of the caller's
// endpoints, at the cost of one extra request - the same trade resolveDomain
// makes. Like a domain, it is asked for by name and not searched for in the
// list: an account may hold more endpoints than one response carries.
func resolveEndpoint(ctx context.Context, c *mailvault.Client, arg string) (mailvault.Endpoint, error) {
	if isUUID(arg) {
		return c.GetEndpoint(ctx, arg)
	}
	e, found, err := c.FindEndpoint(ctx, arg)
	if err != nil {
		return mailvault.Endpoint{}, err
	}
	if !found {
		return mailvault.Endpoint{}, notFoundf("no endpoint named %q", arg)
	}
	return e, nil
}

// resolveInbox turns a command argument into an inbox. A UUID is used as an id
// directly; anything else is matched exactly against the caller's inbox names,
// at the cost of one extra request.
func resolveInbox(ctx context.Context, c *mailvault.Client, arg string) (mailvault.Inbox, error) {
	if isUUID(arg) {
		return c.GetInbox(ctx, arg)
	}
	items, err := c.ListInboxes(ctx)
	if err != nil {
		return mailvault.Inbox{}, err
	}
	for _, i := range items {
		if i.Name == arg {
			return i, nil
		}
	}
	return mailvault.Inbox{}, notFoundf("no inbox named %q", arg)
}

// resolveAddress turns a command argument into an address. A UUID is an id;
// otherwise the argument is an address — "hi@example.com" for an alias, or
// "@example.com" for the domain's catch-all.
func resolveAddress(ctx context.Context, c *mailvault.Client, arg string) (mailvault.Address, error) {
	if isUUID(arg) {
		return c.GetAddress(ctx, arg)
	}

	local, domainName, ok := splitAddressArg(arg)
	if !ok {
		return mailvault.Address{}, usagef("%q is not an address: write hi@example.com, or @example.com for the catch-all", arg)
	}

	d, err := resolveDomain(ctx, c, domainName)
	if err != nil {
		return mailvault.Address{}, err
	}
	// One address asked for by name, not the domain's list searched here: a
	// domain may hold more addresses than one response carries.
	a, found, err := c.FindAddress(ctx, d.ID, local)
	if err != nil {
		return mailvault.Address{}, err
	}
	if !found {
		return mailvault.Address{}, notFoundf("no such address: %s", arg)
	}
	return a, nil
}

// splitAddressArg splits "hi@example.com" into its local part and domain.
// A leading "@" means the catch-all, and returns a nil local part — the same
// null the API uses for it.
func splitAddressArg(arg string) (local *string, domain string, ok bool) {
	at := strings.LastIndex(arg, "@")
	if at < 0 || at == len(arg)-1 {
		return nil, "", false
	}
	domain = arg[at+1:]
	if at == 0 {
		return nil, domain, true
	}
	l := strings.ToLower(arg[:at])
	return &l, domain, true
}

// formatAddress renders an address the way a command accepts it back.
func formatAddress(a mailvault.Address) string {
	if a.LocalPart == nil {
		return "@" + a.Domain
	}
	return *a.LocalPart + "@" + a.Domain
}
