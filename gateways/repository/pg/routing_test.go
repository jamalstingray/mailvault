package pg

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/mailvault/mailvault/domain/endpoint"
	"github.com/mailvault/mailvault/domain/forward"
	"github.com/mailvault/mailvault/domain/routing"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestRoutingRepository_OwnershipIsolation(t *testing.T) {
	if testing.Short() {
		t.Skip("requires docker")
	}
	pool := startPostgresPool(t)
	ctx := context.Background()
	repo := NewRoutingRepository(pool)
	owner := insertUser(t, pool, "o@x.test")
	other := insertUser(t, pool, "p@x.test")

	d, err := repo.CreateDomain(ctx, owner, "example.com", "tok")
	require.NoError(t, err)
	// A second user may *claim* the same domain: uniqueness is per user for a
	// claim, and global only among verified domains (see the migration's own
	// comment on idx_domains_one_verified). What another user must not be able
	// to do is read, change or delete this user's row — which is what the rest
	// of this test pins.
	_, err = repo.CreateDomain(ctx, other, "example.com", "tok2")
	require.NoError(t, err)
	// The same user re-adding it is still a duplicate.
	_, err = repo.CreateDomain(ctx, owner, "example.com", "tok3")
	assert.ErrorIs(t, err, routing.ErrDomainTaken)

	_, err = repo.GetDomain(ctx, other, d.ID)
	assert.ErrorIs(t, err, routing.ErrNotFound)
	assert.ErrorIs(t, repo.DeleteDomain(ctx, other, d.ID), routing.ErrNotFound)
	_, err = repo.CreateAddress(ctx, other, d.ID, str("a"), []string{"x@d.test"}, nil, nil)
	assert.ErrorIs(t, err, routing.ErrNotFound)

	a, err := repo.CreateAddress(ctx, owner, d.ID, str("a"), []string{"x@d.test"}, nil, nil)
	require.NoError(t, err)
	assert.Equal(t, "example.com", a.Domain)
	_, err = repo.CreateAddress(ctx, owner, d.ID, str("a"), []string{"y@d.test"}, nil, nil)
	assert.ErrorIs(t, err, routing.ErrAddressTaken)
	_, err = repo.CreateAddress(ctx, owner, d.ID, nil, nil, nil, nil)
	require.NoError(t, err)
	_, err = repo.CreateAddress(ctx, owner, d.ID, nil, nil, nil, nil)
	assert.ErrorIs(t, err, routing.ErrAddressTaken, "second catch-all")

	_, err = repo.GetAddress(ctx, other, a.ID)
	assert.ErrorIs(t, err, routing.ErrNotFound)
	_, err = repo.UpdateAddress(ctx, other, a.ID, routing.AddressChange{Destinations: []string{"z@d.test"}, Enabled: true})
	assert.ErrorIs(t, err, routing.ErrNotFound)
	assert.ErrorIs(t, repo.DeleteAddress(ctx, other, a.ID), routing.ErrNotFound)

	list, err := repo.ListAddresses(ctx, other, routing.AddressQuery{Limit: 100})
	require.NoError(t, err)
	assert.Empty(t, list)
	list, err = repo.ListAddresses(ctx, owner, routing.AddressQuery{DomainID: &d.ID, Limit: 100})
	require.NoError(t, err)
	assert.Len(t, list, 2)

	hosts, err := repo.UserHostsDomain(ctx, owner, "example.com")
	require.NoError(t, err)
	assert.True(t, hosts)
	// other holds its own claim on example.com (created above), so this
	// reports true for that user too — UserHostsDomain answers "does this
	// user host this name", which is exactly what the self-loop rule needs.
	// A name neither user claimed is the negative case.
	hosts, err = repo.UserHostsDomain(ctx, other, "unclaimed.test")
	require.NoError(t, err)
	assert.False(t, hosts)

	now := time.Now()
	require.NoError(t, repo.SetDomainStatus(ctx, d.ID, routing.StatusVerified, &now))
	got, _ := repo.GetDomain(ctx, owner, d.ID)
	assert.Equal(t, routing.StatusVerified, got.Status)
	assert.NotNil(t, got.VerifiedAt)

	upd, err := repo.UpdateAddress(ctx, owner, a.ID, routing.AddressChange{Destinations: []string{"z@d.test"}, Enabled: false})
	require.NoError(t, err)
	assert.False(t, upd.Enabled)
	assert.Equal(t, []string{"z@d.test"}, upd.Destinations)
	require.NoError(t, repo.DeleteDomain(ctx, owner, d.ID))
	_, err = repo.GetAddress(ctx, owner, a.ID)
	assert.ErrorIs(t, err, routing.ErrNotFound, "cascade")
}

// TestRoutingRepository_OnlyOneAccountMayVerifyADomain is the schema half of
// the anti-squatting rule: any number of accounts may hold a
// pending claim on the same domain, exactly one may hold a verified one, and
// mail routes to that one.
//
// Without this, a global UNIQUE(domain) meant the first account to type
// "example.com" — with no proof of anything — permanently locked out the
// domain's real owner.
func TestRoutingRepository_OnlyOneAccountMayVerifyADomain(t *testing.T) {
	if testing.Short() {
		t.Skip("requires docker")
	}
	pool := startPostgresPool(t)
	ctx := context.Background()
	repo := NewRoutingRepository(pool)
	forwardRepo := NewForwardRepository(pool)

	first := insertUser(t, pool, "first@x.test")
	second := insertUser(t, pool, "second@x.test")

	a, err := repo.CreateDomain(ctx, first, "example.com", "tok-a")
	require.NoError(t, err)
	b, err := repo.CreateDomain(ctx, second, "example.com", "tok-b")
	require.NoError(t, err, "two accounts may both hold a pending claim")

	now := time.Now()
	require.NoError(t, repo.SetDomainStatus(ctx, a.ID, routing.StatusVerified, &now),
		"the first account to prove DNS ownership wins the domain")
	assert.ErrorIs(t, repo.SetDomainStatus(ctx, b.ID, routing.StatusVerified, &now),
		routing.ErrDomainTaken,
		"a second verified claim on the same domain must be refused by idx_domains_one_verified")

	// Mail routes to the verified claim, not to whichever row Postgres
	// happens to return first: the losing claim owns no mailbox here.
	winner := insertAddress(t, pool, a.ID, str("hello"), []string{"winner@dest.test"}, true)
	insertAddress(t, pool, b.ID, str("hello"), []string{"loser@dest.test"}, true)

	r, err := forwardRepo.ResolveRecipient(ctx, "example.com", "hello")
	require.NoError(t, err)
	assert.Equal(t, winner, r.AddressID)
	assert.Equal(t, []string{"winner@dest.test"}, r.Destinations)
}

// TestResolveRecipient_UnverifiedClaimsAloneAreNotVerified pins the other
// side of the ORDER BY in forwardResolveRecipientSQL: several rows for one
// domain, none of them verified, must still report ErrDomainNotVerified
// rather than picking one arbitrarily and routing mail through it.
func TestResolveRecipient_UnverifiedClaimsAloneAreNotVerified(t *testing.T) {
	if testing.Short() {
		t.Skip("requires docker")
	}
	pool := startPostgresPool(t)
	ctx := context.Background()

	first := insertUser(t, pool, "first@x.test")
	second := insertUser(t, pool, "second@x.test")
	d1 := insertDomain(t, pool, first, "example.com", "pending")
	d2 := insertDomain(t, pool, second, "example.com", "failed")
	insertAddress(t, pool, d1, str("hello"), []string{"a@dest.test"}, true)
	insertAddress(t, pool, d2, str("hello"), []string{"b@dest.test"}, true)

	_, err := NewForwardRepository(pool).ResolveRecipient(ctx, "example.com", "hello")
	assert.ErrorIs(t, err, forward.ErrDomainNotVerified)
}

// TestRoutingRepository_GarbageIDsAreNotFound pins the mapping for a
// caller-supplied id that is not a UUID at all.
//
// Every `WHERE id = $n` in this file compares against a UUID column, so
// Postgres refuses to parse "not-a-uuid" and raises 22P02 before the row
// filter ever runs. Left unmapped that surfaced as a 500 with the caller's
// own string echoed into the server log — an unauthenticated attacker
// choosing what gets written to disk, and a status code that says "we broke"
// for what is really "no such row". A garbage id names no row the user owns,
// which is exactly what ErrNotFound means.
func TestRoutingRepository_GarbageIDsAreNotFound(t *testing.T) {
	if testing.Short() {
		t.Skip("requires docker")
	}
	pool := startPostgresPool(t)
	ctx := context.Background()
	repo := NewRoutingRepository(pool)
	user := insertUser(t, pool, "o@x.test")

	const garbage = "'; DROP TABLE domains; --"

	_, err := repo.GetDomain(ctx, user, garbage)
	assert.ErrorIs(t, err, routing.ErrNotFound, "GetDomain")
	assert.ErrorIs(t, repo.DeleteDomain(ctx, user, garbage), routing.ErrNotFound, "DeleteDomain")
	assert.ErrorIs(t, repo.SetDomainStatus(ctx, garbage, routing.StatusFailed, nil),
		routing.ErrNotFound, "SetDomainStatus")

	_, err = repo.CreateAddress(ctx, user, garbage, str("a"), []string{"x@d.test"}, nil, nil)
	assert.ErrorIs(t, err, routing.ErrNotFound, "CreateAddress")

	_, err = repo.GetAddress(ctx, user, garbage)
	assert.ErrorIs(t, err, routing.ErrNotFound, "GetAddress")
	_, err = repo.UpdateAddress(ctx, user, garbage, routing.AddressChange{Destinations: []string{"x@d.test"}, Enabled: true})
	assert.ErrorIs(t, err, routing.ErrNotFound, "UpdateAddress")
	assert.ErrorIs(t, repo.DeleteAddress(ctx, user, garbage), routing.ErrNotFound, "DeleteAddress")

	// ListAddresses narrows on a caller-supplied ?domain= value, so it takes
	// the same garbage by the same route.
	domainID := garbage
	_, err = repo.ListAddresses(ctx, user, routing.AddressQuery{DomainID: &domainID, Limit: 100})
	assert.ErrorIs(t, err, routing.ErrNotFound, "ListAddresses")
}

// TestRoutingRepository_CreateAddressUnderADeletedDomainIsNotFound pins the
// other half of CreateAddress's mapping: the ownership pre-check and the
// INSERT are two statements, so a domain deleted between them turns the
// insert into a foreign-key violation (23503) rather than a missing row. The
// caller asked to add an alias under a domain that no longer exists, which is
// ErrNotFound, not a 500.
func TestRoutingRepository_CreateAddressUnderADeletedDomainIsNotFound(t *testing.T) {
	if testing.Short() {
		t.Skip("requires docker")
	}
	pool := startPostgresPool(t)
	ctx := context.Background()
	repo := NewRoutingRepository(pool)
	user := insertUser(t, pool, "o@x.test")

	// A well-formed UUID that names no domains row: the FK has nothing to
	// point at, exactly as it would after a concurrent DeleteDomain.
	const orphan = "00000000-0000-0000-0000-000000000001"
	_, err := pool.Exec(ctx,
		`INSERT INTO addresses (domain_id, local_part, destinations) VALUES ($1, 'a', '{x@d.test}')`,
		orphan)
	require.Error(t, err, "sanity: the FK must actually reject this")

	_, err = repo.CreateAddress(ctx, user, orphan, str("a"), []string{"x@d.test"}, nil, nil)
	assert.ErrorIs(t, err, routing.ErrNotFound)
}

// sampleTestEndpoint builds a minimal, valid endpoint for userID, for tests
// in this package that only need an endpoint id to attach to an address.
func sampleTestEndpoint(userID, name string) endpoint.Endpoint {
	return endpoint.Endpoint{
		UserID:       userID,
		Name:         name,
		URL:          "https://hooks.example.test/" + name,
		AgeRecipient: "age1ql3z7hjy54pw3hyww5ayyfg7zqgvc7w3j2elw8zmrj2kg5sfn9aqmcac8p",
		Encrypt:      true,
		Format:       endpoint.FormatJSON,
		State:        endpoint.StatePending,
		VerifyToken:  "tok-0000000000000000000000000000",
	}
}

// TestRoutingRepository_AddressCarriesItsEndpointIDs pins the read side of
// the address/endpoint attachment: CreateAddress writes address_endpoints in
// the same transaction as the row, and every read — including the RETURNING
// path taken right after the write — must aggregate it back.
func TestRoutingRepository_AddressCarriesItsEndpointIDs(t *testing.T) {
	if testing.Short() {
		t.Skip("requires docker")
	}
	pool := startPostgresPool(t)
	ctx := context.Background()
	user := insertUser(t, pool, "sinks@x.test")

	endpoints := NewEndpointRepository(pool)
	ep, err := endpoints.Create(ctx, sampleTestEndpoint(user, "prod"))
	require.NoError(t, err)

	repo := NewRoutingRepository(pool)
	dom, err := repo.CreateDomain(ctx, user, "example.test", "tok")
	require.NoError(t, err)

	// No destinations at all: the endpoint is the only sink, which is only
	// legal because the 000002 migration dropped the destinations floor to
	// zero — see the comment on addresses_destinations_bounds.
	addr, err := repo.CreateAddress(ctx, user, dom.ID, str("hi"), nil, []string{ep.ID}, nil)
	require.NoError(t, err)
	assert.Empty(t, addr.Destinations)
	assert.Equal(t, []string{ep.ID}, addr.EndpointIDs)

	got, err := repo.GetAddress(ctx, user, addr.ID)
	require.NoError(t, err)
	assert.Equal(t, []string{ep.ID}, got.EndpointIDs)

	list, err := repo.ListAddresses(ctx, user, routing.AddressQuery{Limit: 100})
	require.NoError(t, err)
	require.Len(t, list, 1)
	assert.Equal(t, []string{ep.ID}, list[0].EndpointIDs)

	// UpdateAddress replaces the attachment set wholesale, same as
	// destinations: detaching leaves EndpointIDs empty, not stale.
	updated, err := repo.UpdateAddress(ctx, user, addr.ID, routing.AddressChange{Destinations: []string{"you@elsewhere.test"}, Enabled: true})
	require.NoError(t, err)
	assert.Empty(t, updated.EndpointIDs)
}

// TestRoutingRepository_CreateAddressRefusesAnotherUsersEndpoint pins the
// ownership check inside attachEndpoints: an endpoint id is client-supplied,
// and one that belongs to a different user must fail the whole write rather
// than being silently dropped, or the caller would believe mail goes
// somewhere it does not.
func TestRoutingRepository_CreateAddressRefusesAnotherUsersEndpoint(t *testing.T) {
	if testing.Short() {
		t.Skip("requires docker")
	}
	pool := startPostgresPool(t)
	ctx := context.Background()
	owner := insertUser(t, pool, "owner@x.test")
	other := insertUser(t, pool, "other@x.test")

	endpoints := NewEndpointRepository(pool)
	theirs, err := endpoints.Create(ctx, sampleTestEndpoint(other, "theirs"))
	require.NoError(t, err)

	repo := NewRoutingRepository(pool)
	dom, err := repo.CreateDomain(ctx, owner, "example.test", "tok")
	require.NoError(t, err)

	_, err = repo.CreateAddress(ctx, owner, dom.ID, str("hi"), nil, []string{theirs.ID}, nil)
	assert.ErrorIs(t, err, routing.ErrNotFound)

	// The failed attempt must not have created a stray address row: the
	// whole transaction rolls back, not just the endpoint attachment.
	list, err := repo.ListAddresses(ctx, owner, routing.AddressQuery{Limit: 100})
	require.NoError(t, err)
	assert.Empty(t, list)
}

func TestRoutingAddress_AttachesAndReadsBackAnInbox(t *testing.T) {
	if testing.Short() {
		t.Skip("requires docker")
	}
	pool := startPostgresPool(t)
	ctx := context.Background()
	repo := NewRoutingRepository(pool)
	owner := insertUser(t, pool, "owner@x.test")
	first := insertInbox(t, pool, owner, "first", testAgeRecipient)
	second := insertInbox(t, pool, owner, "second", testAgeRecipient)
	dom, err := repo.CreateDomain(ctx, owner, "example.test", "tok")
	require.NoError(t, err)

	created, err := repo.CreateAddress(ctx, owner, dom.ID, str("hi"), nil, nil, &first)
	require.NoError(t, err)
	require.NotNil(t, created.InboxID)
	assert.Equal(t, first, *created.InboxID)

	got, err := repo.GetAddress(ctx, owner, created.ID)
	require.NoError(t, err)
	require.NotNil(t, got.InboxID)
	assert.Equal(t, first, *got.InboxID)

	list, err := repo.ListAddresses(ctx, owner, routing.AddressQuery{Limit: 100})
	require.NoError(t, err)
	require.Len(t, list, 1)
	require.NotNil(t, list[0].InboxID)
	assert.Equal(t, first, *list[0].InboxID)

	updated, err := repo.UpdateAddress(ctx, owner, created.ID, routing.AddressChange{InboxID: &second, Enabled: true})
	require.NoError(t, err)
	require.NotNil(t, updated.InboxID)
	assert.Equal(t, second, *updated.InboxID)
}

// TestRoutingAddress_AnotherUsersInboxIsNotFound pins the ownership check on
// inbox_id: the foreign key alone would accept any user's inbox.
func TestRoutingAddress_AnotherUsersInboxIsNotFound(t *testing.T) {
	if testing.Short() {
		t.Skip("requires docker")
	}
	pool := startPostgresPool(t)
	ctx := context.Background()
	repo := NewRoutingRepository(pool)
	owner := insertUser(t, pool, "owner@x.test")
	other := insertUser(t, pool, "other@x.test")
	theirs := insertInbox(t, pool, other, "theirs", testAgeRecipient)
	dom, err := repo.CreateDomain(ctx, owner, "example.test", "tok")
	require.NoError(t, err)
	garbage, nul := "not-a-uuid", "\x00"
	refused := map[string]*string{"another user's": &theirs, "not a uuid": &garbage, "a NUL": &nul}

	for name, id := range refused {
		_, err = repo.CreateAddress(ctx, owner, dom.ID, str("hi"), nil, nil, id)
		assert.ErrorIs(t, err, routing.ErrNotFound, name)
	}
	list, err := repo.ListAddresses(ctx, owner, routing.AddressQuery{Limit: 100})
	require.NoError(t, err)
	assert.Empty(t, list, "the refused create rolls back the address row")

	a, err := repo.CreateAddress(ctx, owner, dom.ID, str("hi"), []string{"x@d.test"}, nil, nil)
	require.NoError(t, err)
	for name, id := range refused {
		_, err = repo.UpdateAddress(ctx, owner, a.ID, routing.AddressChange{Destinations: []string{"z@d.test"}, InboxID: id, Enabled: false})
		assert.ErrorIs(t, err, routing.ErrNotFound, name)
	}
	got, err := repo.GetAddress(ctx, owner, a.ID)
	require.NoError(t, err)
	assert.Equal(t, a, got, "the refused update leaves the row unchanged")
}

func TestRoutingAddress_UpdateWithNilDetaches(t *testing.T) {
	if testing.Short() {
		t.Skip("requires docker")
	}
	pool := startPostgresPool(t)
	ctx := context.Background()
	repo := NewRoutingRepository(pool)
	owner := insertUser(t, pool, "owner@x.test")
	inboxID := insertInbox(t, pool, owner, "mine", testAgeRecipient)
	dom, err := repo.CreateDomain(ctx, owner, "example.test", "tok")
	require.NoError(t, err)
	a, err := repo.CreateAddress(ctx, owner, dom.ID, str("hi"), []string{"x@d.test"}, nil, &inboxID)
	require.NoError(t, err)

	updated, err := repo.UpdateAddress(ctx, owner, a.ID, routing.AddressChange{Destinations: []string{"x@d.test"}, Enabled: true})
	require.NoError(t, err)
	assert.Nil(t, updated.InboxID)
	got, err := repo.GetAddress(ctx, owner, a.ID)
	require.NoError(t, err)
	assert.Nil(t, got.InboxID)
}

// The UpdateAddress version tests pin the guard against lost updates. An
// update replaces the whole address, so two edits prepared from the same
// read cannot both be applied without one undoing the other; naming the
// version lets exactly one through.

func newVersionedAddress(t *testing.T) (*RoutingRepository, *EndpointRepository, string, routing.Address, context.Context) {
	t.Helper()
	pool := startPostgresPool(t)
	ctx := context.Background()
	user := insertUser(t, pool, "versions@x.test")
	repo := NewRoutingRepository(pool)
	dom, err := repo.CreateDomain(ctx, user, "example.test", "tok")
	require.NoError(t, err)
	addr, err := repo.CreateAddress(ctx, user, dom.ID, str("hi"), []string{"a@d.test", "b@d.test"}, nil, nil)
	require.NoError(t, err)
	return repo, NewEndpointRepository(pool), user, addr, ctx
}

func TestRoutingRepository_UpdateAddressRefusesAVersionThatIsNoLongerCurrent(t *testing.T) {
	if testing.Short() {
		t.Skip("requires docker")
	}
	repo, endpoints, user, addr, ctx := newVersionedAddress(t)
	require.Equal(t, int64(1), addr.Version)
	ep, err := endpoints.Create(ctx, sampleTestEndpoint(user, "prod"))
	require.NoError(t, err)

	// Two edits were prepared from version 1. The first removes b.
	updated, err := repo.UpdateAddress(ctx, user, addr.ID, routing.AddressChange{Destinations: []string{"a@d.test"}, Enabled: true, IfVersion: 1})
	require.NoError(t, err)
	assert.Equal(t, int64(2), updated.Version)

	// The second disables the alias and attaches an endpoint, and carries
	// the destinations it read. It is refused, and none of it is written:
	// not the flag, not b, and not the endpoint, which is a row in another
	// table written by a later statement of the same transaction.
	_, err = repo.UpdateAddress(ctx, user, addr.ID, routing.AddressChange{Destinations: []string{"a@d.test", "b@d.test"}, EndpointIDs: []string{ep.ID}, Enabled: false, IfVersion: 1})
	assert.ErrorIs(t, err, routing.ErrVersionMismatch)

	got, err := repo.GetAddress(ctx, user, addr.ID)
	require.NoError(t, err)
	assert.Equal(t, []string{"a@d.test"}, got.Destinations)
	assert.True(t, got.Enabled)
	assert.Empty(t, got.EndpointIDs)
	assert.Equal(t, int64(2), got.Version)

	// Read again, and the same intent goes through on top of the first edit.
	updated, err = repo.UpdateAddress(ctx, user, addr.ID, routing.AddressChange{Destinations: []string{"a@d.test"}, EndpointIDs: []string{ep.ID}, Enabled: false, IfVersion: 2})
	require.NoError(t, err)
	assert.Equal(t, []string{"a@d.test"}, updated.Destinations)
	assert.False(t, updated.Enabled)
	assert.Equal(t, []string{ep.ID}, updated.EndpointIDs)
	assert.Equal(t, int64(3), updated.Version)
}

// TestRoutingRepository_UpdateAddressWithAVersionStillReportsNotFound keeps
// the two reasons an update matches nothing apart.
func TestRoutingRepository_UpdateAddressWithAVersionStillReportsNotFound(t *testing.T) {
	if testing.Short() {
		t.Skip("requires docker")
	}
	repo, _, user, addr, ctx := newVersionedAddress(t)

	const otherUser = "00000000-0000-0000-0000-000000000000"
	_, err := repo.UpdateAddress(ctx, otherUser, addr.ID, routing.AddressChange{Destinations: []string{"z@d.test"}, Enabled: true, IfVersion: 1})
	assert.ErrorIs(t, err, routing.ErrNotFound)

	_, err = repo.UpdateAddress(ctx, user, "not-a-uuid", routing.AddressChange{Destinations: []string{"z@d.test"}, Enabled: true, IfVersion: 1})
	assert.ErrorIs(t, err, routing.ErrNotFound)

	require.NoError(t, repo.DeleteAddress(ctx, user, addr.ID))
	_, err = repo.UpdateAddress(ctx, user, addr.ID, routing.AddressChange{Destinations: []string{"z@d.test"}, Enabled: true, IfVersion: 1})
	assert.ErrorIs(t, err, routing.ErrNotFound)
}

// TestRoutingRepository_UpdateAddressWithoutAVersionIsUnconditional keeps the
// door open for a caller that never read a version. It still advances the
// version, so a caller that did read one finds out.
func TestRoutingRepository_UpdateAddressWithoutAVersionIsUnconditional(t *testing.T) {
	if testing.Short() {
		t.Skip("requires docker")
	}
	repo, _, user, addr, ctx := newVersionedAddress(t)

	_, err := repo.UpdateAddress(ctx, user, addr.ID, routing.AddressChange{Destinations: []string{"a@d.test"}, Enabled: true})
	require.NoError(t, err)
	updated, err := repo.UpdateAddress(ctx, user, addr.ID, routing.AddressChange{Destinations: []string{"c@d.test"}, Enabled: false})
	require.NoError(t, err)
	assert.Equal(t, []string{"c@d.test"}, updated.Destinations)
	assert.Equal(t, int64(3), updated.Version)
}

// TestRoutingRepository_ConcurrentAddressUpdatesFromTheSameReadLetOneThrough
// runs the two edits for real, on separate connections. Exactly one may land,
// and the address must then be that edit in full.
func TestRoutingRepository_ConcurrentAddressUpdatesFromTheSameReadLetOneThrough(t *testing.T) {
	if testing.Short() {
		t.Skip("requires docker")
	}
	repo, _, user, addr, ctx := newVersionedAddress(t)

	const rounds = 100
	version := addr.Version
	for i := 0; i < rounds; i++ {
		// Every round starts from both destinations, enabled.
		reset, err := repo.UpdateAddress(ctx, user, addr.ID, routing.AddressChange{Destinations: []string{"a@d.test", "b@d.test"}, Enabled: true, IfVersion: version})
		require.NoError(t, err)
		version = reset.Version

		var (
			wg                    sync.WaitGroup
			start                 = make(chan struct{})
			removeErr, disableErr error
		)
		wg.Add(2)
		go func() {
			defer wg.Done()
			<-start
			_, removeErr = repo.UpdateAddress(ctx, user, addr.ID, routing.AddressChange{Destinations: []string{"a@d.test"}, Enabled: true, IfVersion: version})
		}()
		go func() {
			defer wg.Done()
			<-start
			_, disableErr = repo.UpdateAddress(ctx, user, addr.ID, routing.AddressChange{Destinations: []string{"a@d.test", "b@d.test"}, Enabled: false, IfVersion: version})
		}()
		close(start)
		wg.Wait()

		got, err := repo.GetAddress(ctx, user, addr.ID)
		require.NoError(t, err)
		require.Equal(t, version+1, got.Version, "round %d", i)

		switch {
		case removeErr == nil && disableErr != nil:
			require.ErrorIs(t, disableErr, routing.ErrVersionMismatch)
			require.Equal(t, []string{"a@d.test"}, got.Destinations, "round %d", i)
			require.True(t, got.Enabled, "round %d", i)
		case disableErr == nil && removeErr != nil:
			require.ErrorIs(t, removeErr, routing.ErrVersionMismatch)
			require.Equal(t, []string{"a@d.test", "b@d.test"}, got.Destinations, "round %d", i)
			require.False(t, got.Enabled, "round %d", i)
		default:
			t.Fatalf("round %d: exactly one edit must land (remove: %v, disable: %v)", i, removeErr, disableErr)
		}
		version = got.Version
	}
}
