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

// sinks is where an address delivers: destinations it forwards to, endpoints
// it posts to, and an inbox it stores in. The same shape is what a caller
// asks for and, once validateSinks has been through it, what is stored.
type sinks struct {
	destinations []string
	endpointIDs  []string
	inboxID      *string
}

// subject is the address a set of sinks is for, as far as the rules care.
type subject struct {
	userID     string
	domainName string
	// self is "local@domain" for an alias and "" for a catch-all, which is
	// also how the two are told apart: a catch-all has no address of its own.
	self string
}

func (s subject) catchAll() bool { return s.self == "" }

// validateSinks applies the rules on where an address may deliver, which are
// the same whether it is being created or edited, and returns what to store.
//
// The address must deliver somewhere: a destination, an endpoint or an
// inbox. A catch-all takes endpoints and an inbox only. Destinations may be
// empty, but only when another sink takes over.
func (uc *UseCase) validateSinks(ctx context.Context, of subject, in sinks) (sinks, error) {
	if of.catchAll() && len(in.destinations) > 0 {
		return sinks{}, ErrCatchAllDestinations
	}

	endpoints, err := validateEndpoints(in.endpointIDs)
	if err != nil {
		return sinks{}, err
	}

	inbox := validateInboxID(in.inboxID)

	var dests []string
	if len(in.destinations) > 0 {
		dests, err = uc.validateDestinations(ctx, of.userID, of.domainName, of.self, in.destinations)
		if err != nil {
			return sinks{}, err
		}
	}
	if len(dests) == 0 && len(endpoints) == 0 && inbox == nil {
		return sinks{}, ErrNoSinks
	}
	return sinks{destinations: dests, endpointIDs: endpoints, inboxID: inbox}, nil
}

// AddAddress creates an alias (localPart non-nil) or a catch-all (localPart
// nil) under domainID, which must be owned by userID. Where it may deliver
// is validateSinks' to say.
func (uc *UseCase) AddAddress(ctx context.Context, userID, domainID string, localPart *string, destinations, endpointIDs []string, inboxID *string) (Address, error) {
	domain, err := uc.repo.GetDomain(ctx, userID, domainID)
	if err != nil {
		return Address{}, err
	}

	normLocalPart, self, err := normalizeLocalPartAndSelf(localPart, domain.Name)
	if err != nil {
		return Address{}, err
	}

	to, err := uc.validateSinks(ctx,
		subject{userID: userID, domainName: domain.Name, self: self},
		sinks{destinations: destinations, endpointIDs: endpointIDs, inboxID: inboxID})
	if err != nil {
		return Address{}, err
	}

	addr, err := uc.repo.CreateAddress(ctx, userID, domainID, normLocalPart, to.destinations, to.endpointIDs, to.inboxID)
	if err != nil {
		return Address{}, err
	}

	uc.log.InfoContext(ctx, "address added",
		"user_id", userID, "domain_id", domainID, "address_id", addr.ID)
	return addr, nil
}

// UpdateAddress replaces an existing address's destinations, endpoint
// attachments, inbox and enabled flag with those of c, subject to the same
// validation as AddAddress: validateSinks, applied to the address as it is
// stored.
//
// c.IfVersion, unless zero, is the Address.Version the caller's edit was
// based on: if the address has been edited since, nothing is written and the
// result is ErrVersionMismatch. A caller that read an address, changed one
// thing and sends everything back should set it, or it undoes whatever was
// edited in between, such as putting back a destination someone removed.
func (uc *UseCase) UpdateAddress(ctx context.Context, userID, id string, c AddressChange) (Address, error) {
	existing, err := uc.repo.GetAddress(ctx, userID, id)
	if err != nil {
		return Address{}, err
	}

	self := ""
	if existing.LocalPart != nil {
		self = *existing.LocalPart + "@" + existing.Domain
	}

	to, err := uc.validateSinks(ctx,
		subject{userID: userID, domainName: existing.Domain, self: self},
		sinks{destinations: c.Destinations, endpointIDs: c.EndpointIDs, inboxID: c.InboxID})
	if err != nil {
		return Address{}, err
	}

	// What is stored is what validation made of the sinks, not what was sent.
	c.Destinations, c.EndpointIDs, c.InboxID = to.destinations, to.endpointIDs, to.inboxID
	addr, err := uc.repo.UpdateAddress(ctx, userID, id, c)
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
