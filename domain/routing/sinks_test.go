package routing

import (
	"context"
	"fmt"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func manyEndpoints(n int) []string {
	out := make([]string, n)
	for i := range out {
		out[i] = fmt.Sprintf("ep-%d", i)
	}
	return out
}

// Where an address may deliver is one set of rules, and it is the same set
// whether the address is being created or edited. Every row below is put
// through both, and has to come out the same way from both: the same error,
// or the same sinks stored.
func TestAddressSinks_OneSetOfRulesForCreatingAndEditing(t *testing.T) {
	type row struct {
		name      string
		catchAll  bool
		dests     []string
		endpoints []string
		inbox     *string

		wantErr       error
		wantDests     []string
		wantEndpoints []string
		wantInbox     *string
	}

	rows := []row{
		// --- an alias -------------------------------------------------------
		{name: "alias: a destination, normalised",
			dests: []string{" Me@Dest.TEST "}, wantDests: []string{"me@dest.test"}},
		{name: "alias: the same destination twice is one",
			dests: []string{"me@dest.test", "ME@dest.test", "other@dest.test"}, wantDests: []string{"me@dest.test", "other@dest.test"}},
		{name: "alias: ten destinations",
			dests: many(MaxDestinations), wantDests: many(MaxDestinations)},
		{name: "alias: eleven destinations",
			dests: many(MaxDestinations + 1), wantErr: ErrTooManyDestinations},
		{name: "alias: a destination that is not an address",
			dests: []string{"nope"}, wantErr: ErrInvalidDestination},
		{name: "alias: itself",
			dests: []string{"A@Example.com"}, wantErr: ErrDestinationLoop},
		{name: "alias: another address on its own domain",
			dests: []string{"other@example.com"}, wantErr: ErrDestinationLoop},
		{name: "alias: another domain the same user hosts",
			dests: []string{"x@mine.test"}, wantErr: ErrDestinationLoop},
		{name: "alias: a domain someone else hosts",
			dests: []string{"x@theirs.test"}, wantDests: []string{"x@theirs.test"}},

		// --- endpoints ------------------------------------------------------
		{name: "alias: endpoints and no destination",
			endpoints: []string{"ep-1", "ep-2"}, wantEndpoints: []string{"ep-1", "ep-2"}},
		{name: "alias: the same endpoint twice is one, and a blank id is none",
			endpoints: []string{"ep-1", " ep-1 ", "", "ep-2"}, wantEndpoints: []string{"ep-1", "ep-2"}},
		{name: "alias: as many endpoints as allowed",
			endpoints: manyEndpoints(MaxEndpoints), wantEndpoints: manyEndpoints(MaxEndpoints)},
		{name: "alias: one endpoint too many",
			endpoints: manyEndpoints(MaxEndpoints + 1), wantErr: ErrTooManyEndpoints},
		{name: "alias: only blank endpoint ids is no endpoint at all",
			endpoints: []string{"", "  "}, wantErr: ErrNoSinks},

		// --- an inbox -------------------------------------------------------
		{name: "alias: an inbox alone",
			inbox: str("in-1"), wantInbox: str("in-1")},
		{name: "alias: an inbox id is trimmed",
			inbox: str(" in-1 "), wantInbox: str("in-1")},
		{name: "alias: a blank inbox id is no inbox",
			dests: []string{"me@dest.test"}, inbox: str("  "), wantDests: []string{"me@dest.test"}},
		{name: "alias: a blank inbox id and nothing else",
			inbox: str(""), wantErr: ErrNoSinks},
		{name: "alias: destinations, endpoints and an inbox together",
			dests: []string{"me@dest.test"}, endpoints: []string{"ep-1"}, inbox: str("in-1"),
			wantDests: []string{"me@dest.test"}, wantEndpoints: []string{"ep-1"}, wantInbox: str("in-1")},

		// --- nowhere to deliver ---------------------------------------------
		{name: "alias: nothing", wantErr: ErrNoSinks},
		{name: "alias: empty lists", dests: []string{}, endpoints: []string{}, wantErr: ErrNoSinks},

		// --- a catch-all ----------------------------------------------------
		{name: "catch-all: endpoints", catchAll: true,
			endpoints: []string{"ep-1"}, wantEndpoints: []string{"ep-1"}},
		{name: "catch-all: an inbox", catchAll: true,
			inbox: str("in-1"), wantInbox: str("in-1")},
		{name: "catch-all: endpoints and an inbox", catchAll: true,
			endpoints: []string{"ep-1"}, inbox: str("in-1"), wantEndpoints: []string{"ep-1"}, wantInbox: str("in-1")},
		{name: "catch-all: a destination", catchAll: true,
			dests: []string{"me@dest.test"}, wantErr: ErrCatchAllDestinations},
		{name: "catch-all: a destination beside an endpoint", catchAll: true,
			dests: []string{"me@dest.test"}, endpoints: []string{"ep-1"}, wantErr: ErrCatchAllDestinations},
		{name: "catch-all: a destination beside an inbox", catchAll: true,
			dests: []string{"me@dest.test"}, inbox: str("in-1"), wantErr: ErrCatchAllDestinations},
		{name: "catch-all: a destination that is not even an address", catchAll: true,
			dests: []string{"nope"}, wantErr: ErrCatchAllDestinations},
		{name: "catch-all: one endpoint too many", catchAll: true,
			endpoints: manyEndpoints(MaxEndpoints + 1), wantErr: ErrTooManyEndpoints},
		{name: "catch-all: nothing", catchAll: true, wantErr: ErrNoSinks},
	}

	// A fresh account for every attempt: an alias "a" or the catch-all on
	// example.com, a second domain of the same user, and one of someone else.
	setup := func(t *testing.T) (*UseCase, Domain) {
		t.Helper()
		m := newMem()
		u := uc(m, nil)
		d, err := u.AddDomain(context.Background(), "u1", "example.com")
		require.NoError(t, err)
		_, err = u.AddDomain(context.Background(), "u1", "mine.test")
		require.NoError(t, err)
		_, err = u.AddDomain(context.Background(), "u2", "theirs.test")
		require.NoError(t, err)
		return u, d
	}
	localPart := func(r row) *string {
		if r.catchAll {
			return nil
		}
		return str("a")
	}

	create := func(t *testing.T, r row) (Address, error) {
		u, d := setup(t)
		return u.AddAddress(context.Background(), "u1", d.ID, localPart(r), r.dests, r.endpoints, r.inbox)
	}
	edit := func(t *testing.T, r row) (Address, error) {
		u, d := setup(t)
		// Something valid to edit, with sinks no row uses.
		base, err := u.AddAddress(context.Background(), "u1", d.ID, localPart(r), nil, []string{"ep-before"}, nil)
		require.NoError(t, err)
		return u.UpdateAddress(context.Background(), "u1", base.ID, AddressChange{Destinations: r.dests, EndpointIDs: r.endpoints, InboxID: r.inbox, Enabled: true})
	}

	for _, r := range rows {
		for how, attempt := range map[string]func(*testing.T, row) (Address, error){"create": create, "edit": edit} {
			t.Run(r.name+"/"+how, func(t *testing.T) {
				got, err := attempt(t, r)

				if r.wantErr != nil {
					require.ErrorIs(t, err, r.wantErr)
					return
				}
				require.NoError(t, err)
				assert.Equal(t, r.wantDests, got.Destinations, "destinations")
				assert.ElementsMatch(t, r.wantEndpoints, got.EndpointIDs, "endpoints")
				assert.Equal(t, r.wantEndpoints, append([]string(nil), got.EndpointIDs...), "endpoints, in the order given")
				assert.Equal(t, r.wantInbox, got.InboxID, "inbox")
			})
		}
	}
}

// What is being edited decides which rules apply, not what the edit says: a
// catch-all stays one, and the alias's own address is the one that was
// stored, whatever spelling created it.
func TestUpdateAddress_JudgesTheAddressAsItIsStored(t *testing.T) {
	m := newMem()
	u := uc(m, nil)
	d, err := u.AddDomain(context.Background(), "u1", "example.com")
	require.NoError(t, err)

	alias, err := u.AddAddress(context.Background(), "u1", d.ID, str(" Hello "), []string{"me@dest.test"}, nil, nil)
	require.NoError(t, err)
	_, err = u.UpdateAddress(context.Background(), "u1", alias.ID, AddressChange{Destinations: []string{"HELLO@example.com"}, Enabled: true})
	assert.ErrorIs(t, err, ErrDestinationLoop, "the alias is hello@example.com, as normalised when it was created")
}
