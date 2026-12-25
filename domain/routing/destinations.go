package routing

import (
	"context"
	"fmt"
	"strings"

	"github.com/mailvault/mailvault/internal/mailaddr"
)

// validateDestinations normalises, dedupes (first occurrence wins), bounds,
// and refuses loops. self is "local@domain" for an alias and "" for a
// catch-all; domainName is the alias's own domain.
//
// A loop is any destination that would deliver mail right back into
// domains this server is already forwarding for: the address itself, any
// other address on the same domain (a catch-all forwarding to its own
// domain), or any domain — even a different one — that userID also hosts.
// A destination on a domain some other user hosts is allowed: this server
// has no way to know whether that forms a loop, and refusing it would make
// aliases in different accounts unable to forward to each other.
func (uc *UseCase) validateDestinations(ctx context.Context, userID, domainName, self string, in []string) ([]string, error) {
	if len(in) == 0 {
		return nil, ErrNoDestinations
	}

	seen := make(map[string]bool, len(in))
	out := make([]string, 0, len(in))
	for _, raw := range in {
		norm, err := mailaddr.Normalize(raw)
		if err != nil {
			return nil, fmt.Errorf("%w: %q", ErrInvalidDestination, raw)
		}
		if seen[norm] {
			continue
		}
		seen[norm] = true
		out = append(out, norm)
	}

	if len(out) > MaxDestinations {
		return nil, ErrTooManyDestinations
	}

	for _, dest := range out {
		if dest == self {
			return nil, ErrDestinationLoop
		}

		domainPart := dest[strings.LastIndex(dest, "@")+1:]
		if domainPart == domainName {
			return nil, ErrDestinationLoop
		}

		hosted, err := uc.repo.UserHostsDomain(ctx, userID, domainPart)
		if err != nil {
			return nil, err
		}
		if hosted {
			return nil, ErrDestinationLoop
		}
	}

	return out, nil
}

// validateEndpoints dedupes (first occurrence wins) and bounds the endpoint
// list. It does not check that the ids exist or belong to the caller — the
// repository does that inside the same transaction as the write, which is
// the only place the check cannot be raced.
func validateEndpoints(in []string) ([]string, error) {
	seen := make(map[string]bool, len(in))
	out := make([]string, 0, len(in))
	for _, id := range in {
		id = strings.TrimSpace(id)
		if id == "" || seen[id] {
			continue
		}
		seen[id] = true
		out = append(out, id)
	}
	if len(out) > MaxEndpoints {
		return nil, ErrTooManyEndpoints
	}
	return out, nil
}

// validateInboxID trims the inbox id and treats a blank one as no inbox.
// Like validateEndpoints, it leaves ownership to the repository.
func validateInboxID(in *string) *string {
	if in == nil {
		return nil
	}
	id := strings.TrimSpace(*in)
	if id == "" {
		return nil
	}
	return &id
}

// AddAddress creates an alias (localPart non-nil) or a catch-all (localPart
// nil) under domainID, which must be owned by userID. The address must
// deliver somewhere: destinations, endpointIDs or inboxID. A catch-all takes
// endpoints and an inbox only.
func (uc *UseCase) AddAddress(ctx context.Context, userID, domainID string, localPart *string, destinations, endpointIDs []string, inboxID *string) (Address, error) {
	domain, err := uc.repo.GetDomain(ctx, userID, domainID)
	if err != nil {
		return Address{}, err
	}
	if localPart == nil && len(destinations) > 0 {
		return Address{}, ErrCatchAllDestinations
	}

	normLocalPart, self, err := normalizeLocalPartAndSelf(localPart, domain.Name)
	if err != nil {
		return Address{}, err
	}

	endpoints, err := validateEndpoints(endpointIDs)
	if err != nil {
		return Address{}, err
	}

	inbox := validateInboxID(inboxID)

	// Destinations may be empty, but only when another sink takes over.
	var dests []string
	if len(destinations) > 0 {
		dests, err = uc.validateDestinations(ctx, userID, domain.Name, self, destinations)
		if err != nil {
			return Address{}, err
		}
	}
	if len(dests) == 0 && len(endpoints) == 0 && inbox == nil {
		return Address{}, ErrNoSinks
	}

	addr, err := uc.repo.CreateAddress(ctx, userID, domainID, normLocalPart, dests, endpoints, inbox)
	if err != nil {
		return Address{}, err
	}

	uc.log.InfoContext(ctx, "address added",
		"user_id", userID, "domain_id", domainID, "address_id", addr.ID)
	return addr, nil
}

// UpdateAddress replaces an existing address's destinations, endpoint
// attachments, inbox and enabled flag, subject to the same validation as
// AddAddress.
//
// ifVersion, unless zero, is the Address.Version the caller's edit was based
// on: if the address has been edited since, nothing is written and the
// result is ErrVersionMismatch. A caller that read an address, changed one
// thing and sends everything back should pass it, or it undoes whatever was
// edited in between, such as putting back a destination someone removed.
func (uc *UseCase) UpdateAddress(ctx context.Context, userID, id string, destinations, endpointIDs []string, inboxID *string, enabled bool, ifVersion int64) (Address, error) {
	existing, err := uc.repo.GetAddress(ctx, userID, id)
	if err != nil {
		return Address{}, err
	}

	if existing.LocalPart == nil && len(destinations) > 0 {
		return Address{}, ErrCatchAllDestinations
	}
	self := ""
	if existing.LocalPart != nil {
		self = *existing.LocalPart + "@" + existing.Domain
	}

	endpoints, err := validateEndpoints(endpointIDs)
	if err != nil {
		return Address{}, err
	}

	inbox := validateInboxID(inboxID)

	var dests []string
	if len(destinations) > 0 {
		dests, err = uc.validateDestinations(ctx, userID, existing.Domain, self, destinations)
		if err != nil {
			return Address{}, err
		}
	}
	if len(dests) == 0 && len(endpoints) == 0 && inbox == nil {
		return Address{}, ErrNoSinks
	}

	addr, err := uc.repo.UpdateAddress(ctx, userID, id, dests, endpoints, inbox, enabled, ifVersion)
	if err != nil {
		return Address{}, err
	}

	uc.log.InfoContext(ctx, "address updated", "user_id", userID, "address_id", id)
	return addr, nil
}

// normalizeLocalPartAndSelf normalises localPart (nil stays nil, meaning a
// catch-all) and computes the "self" address validateDestinations uses to
// detect an alias forwarding to itself.
func normalizeLocalPartAndSelf(localPart *string, domainName string) (*string, string, error) {
	if localPart == nil {
		return nil, "", nil
	}
	lp, err := mailaddr.NormalizeLocalPart(*localPart)
	if err != nil {
		return nil, "", fmt.Errorf("%w: %v", ErrInvalidLocalPart, err)
	}
	return &lp, lp + "@" + domainName, nil
}
