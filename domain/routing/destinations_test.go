package routing

import (
	"context"
	"fmt"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func str(s string) *string { return &s }

func TestAddAddress_NormalisesLocalPartAndDestinations(t *testing.T) {
	m := newMem()
	d, _ := uc(m, nil).AddDomain(context.Background(), "u1", "example.com")
	a, err := uc(m, nil).AddAddress(context.Background(), "u1", d.ID, str(" Hello "), []string{" Me@Dest.TEST ", "me@dest.test", "other@dest.test"}, nil, nil)
	require.NoError(t, err)
	assert.Equal(t, "hello", *a.LocalPart)
	assert.Equal(t, []string{"me@dest.test", "other@dest.test"}, a.Destinations, "normalised and deduplicated")
	assert.True(t, a.Enabled)
}

func TestAddAddress_CatchAllHasNilLocalPart(t *testing.T) {
	m := newMem()
	d, _ := uc(m, nil).AddDomain(context.Background(), "u1", "example.com")
	a, err := uc(m, nil).AddAddress(context.Background(), "u1", d.ID, nil, nil, []string{"ep-1"}, nil)
	require.NoError(t, err)
	assert.Nil(t, a.LocalPart)
}

// TestAddAddress_CatchAllRefusesDestinations pins the rule that a catch-all
// delivers to endpoints only. Forwarding every invented local part to a
// mailbox destroys the sending reputation; posting it to an endpoint
// sends nothing out of our IPs. An endpoint alongside does not make
// destinations acceptable.
func TestAddAddress_CatchAllRefusesDestinations(t *testing.T) {
	m := newMem()
	d, _ := uc(m, nil).AddDomain(context.Background(), "u1", "example.com")
	_, err := uc(m, nil).AddAddress(context.Background(), "u1", d.ID, nil, []string{"me@dest.test"}, nil, nil)
	assert.ErrorIs(t, err, ErrCatchAllDestinations)
	_, err = uc(m, nil).AddAddress(context.Background(), "u1", d.ID, nil, []string{"me@dest.test"}, []string{"ep-1"}, nil)
	assert.ErrorIs(t, err, ErrCatchAllDestinations)
	_, err = uc(m, nil).AddAddress(context.Background(), "u1", d.ID, nil, nil, nil, nil)
	assert.ErrorIs(t, err, ErrNoSinks, "a catch-all still needs an endpoint")
}

func TestUpdateAddress_CatchAllRefusesDestinations(t *testing.T) {
	m := newMem()
	d, _ := uc(m, nil).AddDomain(context.Background(), "u1", "example.com")
	created, err := uc(m, nil).AddAddress(context.Background(), "u1", d.ID, nil, nil, []string{"ep-1"}, nil)
	require.NoError(t, err)
	_, err = uc(m, nil).UpdateAddress(context.Background(), "u1", created.ID, AddressChange{Destinations: []string{"me@dest.test"}, EndpointIDs: []string{"ep-1"}, Enabled: true})
	assert.ErrorIs(t, err, ErrCatchAllDestinations)
	got, err := uc(m, nil).UpdateAddress(context.Background(), "u1", created.ID, AddressChange{EndpointIDs: []string{"ep-2"}, Enabled: false})
	require.NoError(t, err)
	assert.Equal(t, []string{"ep-2"}, got.EndpointIDs)
}

func TestAddAddress_DestinationRules(t *testing.T) {
	m := newMem()
	d, _ := uc(m, nil).AddDomain(context.Background(), "u1", "example.com")
	_, _ = uc(m, nil).AddDomain(context.Background(), "u1", "mine.test")
	_, _ = uc(m, nil).AddDomain(context.Background(), "u2", "theirs.test")
	cases := []struct {
		name  string
		lp    *string
		dests []string
		want  error
	}{
		// With no endpoints either, an empty destination list is now the
		// broader "no sink at all" case, not the narrower "destinations were
		// supplied and rejected" one — see TestAddAddress_RequiresAtLeastOneSink.
		{"none", str("a"), nil, ErrNoSinks},
		{"too many", str("a"), many(11), ErrTooManyDestinations},
		{"eleven after dedupe is still too many", str("a"), append(many(11), "x1@d.test"), ErrTooManyDestinations},
		{"invalid", str("a"), []string{"nope"}, ErrInvalidDestination},
		{"self", str("a"), []string{"A@Example.com"}, ErrDestinationLoop},
		{"own other domain", str("a"), []string{"x@mine.test"}, ErrDestinationLoop},
		{"catch-all with any destination", nil, []string{"x@example.com"}, ErrCatchAllDestinations},
		{"someone else's hosted domain is allowed", str("a"), []string{"x@theirs.test"}, nil},
		{"invalid local part", str("  "), []string{"x@d.test"}, ErrInvalidLocalPart},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := uc(m, nil).AddAddress(context.Background(), "u1", d.ID, tc.lp, tc.dests, nil, nil)
			if tc.want == nil {
				assert.NoError(t, err)
			} else {
				assert.ErrorIs(t, err, tc.want)
			}
		})
	}
}

func many(n int) []string {
	out := make([]string, n)
	for i := range out {
		out[i] = fmt.Sprintf("x%d@d.test", i)
	}
	return out
}

func TestUpdateAddress_AppliesTheSameRulesAndCanDisable(t *testing.T) {
	m := newMem()
	d, _ := uc(m, nil).AddDomain(context.Background(), "u1", "example.com")
	a, _ := uc(m, nil).AddAddress(context.Background(), "u1", d.ID, str("a"), []string{"me@dest.test"}, nil, nil)
	_, err := uc(m, nil).UpdateAddress(context.Background(), "u1", a.ID, AddressChange{Destinations: []string{"a@example.com"}, Enabled: true})
	assert.ErrorIs(t, err, ErrDestinationLoop)
	got, err := uc(m, nil).UpdateAddress(context.Background(), "u1", a.ID, AddressChange{Destinations: []string{"New@Dest.test"}, Enabled: false})
	require.NoError(t, err)
	assert.Equal(t, []string{"new@dest.test"}, got.Destinations)
	assert.False(t, got.Enabled)
	_, err = uc(m, nil).UpdateAddress(context.Background(), "u2", a.ID, AddressChange{Destinations: []string{"x@dest.test"}, Enabled: true})
	assert.ErrorIs(t, err, ErrNotFound)
}

func TestAddAddress_RequiresAtLeastOneSink(t *testing.T) {
	m := newMem()
	d, _ := uc(m, nil).AddDomain(context.Background(), "u1", "example.com")
	_, err := uc(m, nil).AddAddress(context.Background(), "u1", d.ID, str("hi"), nil, nil, nil)
	assert.ErrorIs(t, err, ErrNoSinks)
}

func TestAddAddress_AcceptsEndpointsWithNoDestinations(t *testing.T) {
	// This is the whole reason the database floor dropped to zero.
	m := newMem()
	d, _ := uc(m, nil).AddDomain(context.Background(), "u1", "example.com")
	got, err := uc(m, nil).AddAddress(context.Background(), "u1", d.ID, str("hi"), nil, []string{"ep-1"}, nil)
	require.NoError(t, err)
	assert.Empty(t, got.Destinations)
	assert.Equal(t, []string{"ep-1"}, got.EndpointIDs)
}

func TestAddAddress_AcceptsBothSinksTogether(t *testing.T) {
	m := newMem()
	d, _ := uc(m, nil).AddDomain(context.Background(), "u1", "example.com")
	got, err := uc(m, nil).AddAddress(context.Background(), "u1", d.ID, str("hi"),
		[]string{"you@elsewhere.test"}, []string{"ep-1"}, nil)
	require.NoError(t, err)
	assert.Len(t, got.Destinations, 1)
	assert.Len(t, got.EndpointIDs, 1)
}

func TestAddAddress_BoundsTheEndpointFanOut(t *testing.T) {
	m := newMem()
	d, _ := uc(m, nil).AddDomain(context.Background(), "u1", "example.com")
	_, err := uc(m, nil).AddAddress(context.Background(), "u1", d.ID, str("hi"), nil,
		[]string{"ep-1", "ep-2", "ep-3", "ep-4"}, nil)
	assert.ErrorIs(t, err, ErrTooManyEndpoints)
}

func TestAddAddress_DeduplicatesEndpointIDs(t *testing.T) {
	m := newMem()
	d, _ := uc(m, nil).AddDomain(context.Background(), "u1", "example.com")
	got, err := uc(m, nil).AddAddress(context.Background(), "u1", d.ID, str("hi"), nil,
		[]string{"ep-1", "ep-1", "ep-2"}, nil)
	require.NoError(t, err)
	assert.Equal(t, []string{"ep-1", "ep-2"}, got.EndpointIDs)
}

func TestUpdateAddress_RequiresAtLeastOneSink(t *testing.T) {
	m := newMem()
	d, _ := uc(m, nil).AddDomain(context.Background(), "u1", "example.com")
	created, err := uc(m, nil).AddAddress(context.Background(), "u1", d.ID, str("hi"),
		[]string{"you@elsewhere.test"}, nil, nil)
	require.NoError(t, err)

	// Removing the last destination without adding an endpoint would leave
	// an address that accepts mail and delivers it nowhere.
	_, err = uc(m, nil).UpdateAddress(context.Background(), "u1", created.ID, AddressChange{Enabled: true})
	assert.ErrorIs(t, err, ErrNoSinks)
}

func TestAddAddress_AnInboxAloneIsASink(t *testing.T) {
	m := newMem()
	d, _ := uc(m, nil).AddDomain(context.Background(), "u1", "example.com")
	got, err := uc(m, nil).AddAddress(context.Background(), "u1", d.ID, str("hi"), nil, nil, str(" inbox-1 "))
	require.NoError(t, err)
	require.NotNil(t, got.InboxID)
	assert.Equal(t, "inbox-1", *got.InboxID, "the id is trimmed")
}

func TestAddAddress_ACatchAllMayHaveAnInbox(t *testing.T) {
	m := newMem()
	d, _ := uc(m, nil).AddDomain(context.Background(), "u1", "example.com")
	got, err := uc(m, nil).AddAddress(context.Background(), "u1", d.ID, nil, nil, nil, str("inbox-1"))
	require.NoError(t, err)
	assert.Nil(t, got.LocalPart)
	require.NotNil(t, got.InboxID)
	assert.Equal(t, "inbox-1", *got.InboxID)
}

func TestAddAddress_ACatchAllWithAnInboxStillTakesNoDestinations(t *testing.T) {
	m := newMem()
	d, _ := uc(m, nil).AddDomain(context.Background(), "u1", "example.com")
	_, err := uc(m, nil).AddAddress(context.Background(), "u1", d.ID, nil, []string{"me@dest.test"}, nil, str("inbox-1"))
	assert.ErrorIs(t, err, ErrCatchAllDestinations)
}

func TestAddAddress_NoSinkAtAllIsRefused(t *testing.T) {
	m := newMem()
	d, _ := uc(m, nil).AddDomain(context.Background(), "u1", "example.com")
	_, err := uc(m, nil).AddAddress(context.Background(), "u1", d.ID, str("hi"), nil, nil, nil)
	assert.ErrorIs(t, err, ErrNoSinks)
}

func TestAddAddress_ABlankInboxIDMeansNone(t *testing.T) {
	m := newMem()
	d, _ := uc(m, nil).AddDomain(context.Background(), "u1", "example.com")
	_, err := uc(m, nil).AddAddress(context.Background(), "u1", d.ID, str("hi"), nil, nil, str("  "))
	assert.ErrorIs(t, err, ErrNoSinks)

	got, err := uc(m, nil).AddAddress(context.Background(), "u1", d.ID, str("hi"), nil, []string{"ep-1"}, str("  "))
	require.NoError(t, err)
	assert.Nil(t, got.InboxID, "a blank id never reaches the repository")
}

func TestUpdateAddress_DroppingTheOnlySinkIsRefused(t *testing.T) {
	m := newMem()
	d, _ := uc(m, nil).AddDomain(context.Background(), "u1", "example.com")
	created, err := uc(m, nil).AddAddress(context.Background(), "u1", d.ID, str("hi"), nil, nil, str("inbox-1"))
	require.NoError(t, err)

	_, err = uc(m, nil).UpdateAddress(context.Background(), "u1", created.ID, AddressChange{Enabled: true})
	assert.ErrorIs(t, err, ErrNoSinks)

	kept, err := uc(m, nil).UpdateAddress(context.Background(), "u1", created.ID, AddressChange{InboxID: str("inbox-2"), Enabled: true})
	require.NoError(t, err)
	require.NotNil(t, kept.InboxID)
	assert.Equal(t, "inbox-2", *kept.InboxID)
}

// TestUpdateAddress_RefusesAnEditBasedOnAVersionThatIsNoLongerCurrent: two
// edits are prepared from the same read. One removes a destination; the
// other disables the alias and, because an update replaces everything,
// carries the destinations as they were read. Applied, it would put the
// removed destination back.
func TestUpdateAddress_RefusesAnEditBasedOnAVersionThatIsNoLongerCurrent(t *testing.T) {
	m := newMem()
	ctx := context.Background()
	d, err := uc(m, nil).AddDomain(ctx, "u1", "example.com")
	require.NoError(t, err)
	created, err := uc(m, nil).AddAddress(ctx, "u1", d.ID, str("hi"), []string{"a@dest.test", "b@dest.test"}, nil, nil)
	require.NoError(t, err)
	require.Equal(t, int64(1), created.Version)

	updated, err := uc(m, nil).UpdateAddress(ctx, "u1", created.ID, AddressChange{Destinations: []string{"a@dest.test"}, Enabled: true, IfVersion: 1})
	require.NoError(t, err)
	assert.Equal(t, int64(2), updated.Version)

	_, err = uc(m, nil).UpdateAddress(ctx, "u1", created.ID, AddressChange{Destinations: []string{"a@dest.test", "b@dest.test"}, Enabled: false, IfVersion: 1})
	assert.ErrorIs(t, err, ErrVersionMismatch)

	got, err := m.GetAddress(ctx, "u1", created.ID)
	require.NoError(t, err)
	assert.Equal(t, []string{"a@dest.test"}, got.Destinations)
	assert.True(t, got.Enabled)
}
