package pg

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/mailvault/mailvault/domain/routing"
	"github.com/mailvault/mailvault/internal/listing"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// seedAliases creates n aliases on domainID, named prefix000 onwards.
func seedAliases(t *testing.T, repo *RoutingRepository, userID, domainID, prefix string, n int) []routing.Address {
	t.Helper()
	out := make([]routing.Address, 0, n)
	for i := range n {
		a, err := repo.CreateAddress(context.Background(), userID, domainID, str(fmt.Sprintf("%s%03d", prefix, i)), []string{"x@d.test"}, nil, nil)
		require.NoError(t, err)
		out = append(out, a)
	}
	return out
}

// createdAt stamps one creation time on every address named, which is what
// a bulk import in a single transaction does: created_at defaults to now(),
// and now() is the transaction's start.
func createdAt(t *testing.T, pool *pgxpool.Pool, at time.Time, addrs []routing.Address) {
	t.Helper()
	ids := make([]string, len(addrs))
	for i, a := range addrs {
		ids[i] = a.ID
	}
	_, err := pool.Exec(context.Background(), `UPDATE addresses SET created_at = $1 WHERE id = ANY($2::uuid[])`, at, ids)
	require.NoError(t, err)
}

// readAllPages lists q a page at a time, as a client does, and returns the
// pages. It stops at the first page that is not full.
func readAllPages(t *testing.T, repo *RoutingRepository, userID string, q routing.AddressQuery) [][]routing.Address {
	t.Helper()
	var pages [][]routing.Address
	for {
		require.Less(t, len(pages), 1000, "the listing never ends")
		page, err := repo.ListAddresses(context.Background(), userID, q)
		require.NoError(t, err)
		require.LessOrEqual(t, len(page), q.Limit, "a page holds at most the limit")
		pages = append(pages, page)
		if len(page) < q.Limit {
			return pages
		}
		last := page[len(page)-1].Position()
		q.After = &last
	}
}

func idsOf(pages ...[]routing.Address) []string {
	var ids []string
	for _, page := range pages {
		for _, a := range page {
			ids = append(ids, a.ID)
		}
	}
	return ids
}

// The reason a page boundary needs more than a creation time: aliases
// written together share one. A listing that resumed from the time alone
// would either repeat the rest of that instant or skip it.
func TestRoutingRepository_ListAddressesPagesThroughAddressesCreatedAtTheSameInstant(t *testing.T) {
	if testing.Short() {
		t.Skip("requires docker")
	}
	pool := startPostgresPool(t)
	ctx := context.Background()
	repo := NewRoutingRepository(pool)
	user := insertUser(t, pool, "o@x.test")
	d, err := repo.CreateDomain(ctx, user, "example.com", "tok")
	require.NoError(t, err)

	// Three instants, and far more addresses in each than a page holds.
	base := time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)
	const perInstant = 23
	var want []string
	byID := map[string]int{}
	for instant, prefix := range []string{"c", "a", "b"} { // creation order is not name order
		addrs := seedAliases(t, repo, user, d.ID, prefix, perInstant)
		createdAt(t, pool, base.Add(time.Duration(instant)*time.Microsecond), addrs)
		for _, a := range addrs {
			want = append(want, a.ID)
			byID[a.ID] = instant
		}
	}

	for _, limit := range []int{1, 7, perInstant, perInstant + 1, 3 * perInstant, 1000} {
		t.Run(fmt.Sprintf("pages of %d", limit), func(t *testing.T) {
			pages := readAllPages(t, repo, user, routing.AddressQuery{Limit: limit})

			got := idsOf(pages...)
			assert.ElementsMatch(t, want, got, "every address exactly once")
			for i := 1; i < len(got); i++ {
				assert.LessOrEqual(t, byID[got[i-1]], byID[got[i]], "oldest first, position %d", i)
			}
		})
	}

	// The same order every time, or a place in it would mean nothing.
	first := idsOf(readAllPages(t, repo, user, routing.AddressQuery{Limit: 1000})...)
	for range 3 {
		assert.Equal(t, first, idsOf(readAllPages(t, repo, user, routing.AddressQuery{Limit: 10})...))
	}
}

// A list read over several requests is not read in one instant. Whatever
// is added or deleted between two pages, an address that was there
// throughout is returned once: a place in the list is a value, not a row,
// so it survives the address it was taken from.
func TestRoutingRepository_ListAddressesResumesWhateverChangedBetweenPages(t *testing.T) {
	if testing.Short() {
		t.Skip("requires docker")
	}
	pool := startPostgresPool(t)
	ctx := context.Background()
	repo := NewRoutingRepository(pool)
	user := insertUser(t, pool, "o@x.test")
	d, err := repo.CreateDomain(ctx, user, "example.com", "tok")
	require.NoError(t, err)
	addrs := seedAliases(t, repo, user, d.ID, "a", 20)
	createdAt(t, pool, time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC), addrs)

	const limit = 6
	page1, err := repo.ListAddresses(ctx, user, routing.AddressQuery{Limit: limit})
	require.NoError(t, err)
	require.Len(t, page1, limit)
	last := page1[limit-1].Position()

	// Between the pages: the address the place was taken from goes, so does
	// one already read and one not yet read, and a new one arrives.
	require.NoError(t, repo.DeleteAddress(ctx, user, page1[limit-1].ID))
	require.NoError(t, repo.DeleteAddress(ctx, user, page1[0].ID))
	rest, err := repo.ListAddresses(ctx, user, routing.AddressQuery{After: &last, Limit: 1000})
	require.NoError(t, err)
	require.Len(t, rest, len(addrs)-limit, "nothing after the place was lost with the address that marked it")
	gone := rest[3]
	require.NoError(t, repo.DeleteAddress(ctx, user, gone.ID))
	added, err := repo.CreateAddress(ctx, user, d.ID, str("new"), []string{"x@d.test"}, nil, nil)
	require.NoError(t, err)

	pages := readAllPages(t, repo, user, routing.AddressQuery{After: &last, Limit: limit})

	got := append(idsOf(page1), idsOf(pages...)...)
	var want []string
	for _, a := range addrs {
		if a.ID != gone.ID {
			want = append(want, a.ID)
		}
	}
	want = append(want, added.ID)
	assert.ElementsMatch(t, want, got, "every address that was there throughout, once; the new one, once; the deleted one, never")
}

func TestRoutingRepository_ListAddressesFilters(t *testing.T) {
	if testing.Short() {
		t.Skip("requires docker")
	}
	pool := startPostgresPool(t)
	ctx := context.Background()
	repo := NewRoutingRepository(pool)
	user := insertUser(t, pool, "o@x.test")
	other := insertUser(t, pool, "p@x.test")

	add := func(userID, domainID string, localPart *string) routing.Address {
		t.Helper()
		var dests []string
		if localPart != nil {
			dests = []string{"x@d.test"}
		}
		a, err := repo.CreateAddress(ctx, userID, domainID, localPart, dests, nil, nil)
		require.NoError(t, err)
		return a
	}
	one, err := repo.CreateDomain(ctx, user, "one.example", "tok")
	require.NoError(t, err)
	two, err := repo.CreateDomain(ctx, user, "two.example", "tok")
	require.NoError(t, err)
	theirs, err := repo.CreateDomain(ctx, other, "theirs.example", "tok")
	require.NoError(t, err)

	hiOne := add(user, one.ID, str("hi"))
	helloOne := add(user, one.ID, str("hello"))
	allOne := add(user, one.ID, nil)
	hiTwo := add(user, two.ID, str("hi"))
	allTwo := add(user, two.ID, nil)
	add(other, theirs.ID, str("hi"))
	add(other, theirs.ID, nil)

	tests := []struct {
		name string
		q    routing.AddressQuery
		want []routing.Address
	}{
		{"everything of the user", routing.AddressQuery{}, []routing.Address{hiOne, helloOne, allOne, hiTwo, allTwo}},
		{"one domain", routing.AddressQuery{DomainID: &one.ID}, []routing.Address{hiOne, helloOne, allOne}},
		{"an alias of one domain", routing.AddressQuery{DomainID: &one.ID, LocalPart: str("hi")}, []routing.Address{hiOne}},
		{"the catch-all of one domain", routing.AddressQuery{DomainID: &two.ID, CatchAll: new(true)}, []routing.Address{allTwo}},
		{"a local part on every domain", routing.AddressQuery{LocalPart: str("hi")}, []routing.Address{hiOne, hiTwo}},
		{"every catch-all", routing.AddressQuery{CatchAll: new(true)}, []routing.Address{allOne, allTwo}},
		{"every alias", routing.AddressQuery{CatchAll: new(false)}, []routing.Address{hiOne, helloOne, hiTwo}},
		{"an alias nobody has", routing.AddressQuery{DomainID: &one.ID, LocalPart: str("nobody")}, nil},
		{"a local part is matched whole", routing.AddressQuery{LocalPart: str("h")}, nil},
		{"a local part is not a pattern", routing.AddressQuery{LocalPart: str("h%")}, nil},
		{"somebody else's domain", routing.AddressQuery{DomainID: &theirs.ID}, nil},
		{"an alias of somebody else's domain", routing.AddressQuery{DomainID: &theirs.ID, LocalPart: str("hi")}, nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tt.q.Limit = 100
			got, err := repo.ListAddresses(ctx, user, tt.q)
			require.NoError(t, err)
			assert.Equal(t, idsOf(tt.want), idsOf(got))

			// A filter holds across pages as it does within one.
			tt.q.Limit = 1
			assert.Equal(t, idsOf(tt.want), idsOf(readAllPages(t, repo, user, tt.q)...))
		})
	}
}

func TestRoutingRepository_ListAddressesRefusesWhatItCannotRead(t *testing.T) {
	if testing.Short() {
		t.Skip("requires docker")
	}
	pool := startPostgresPool(t)
	ctx := context.Background()
	repo := NewRoutingRepository(pool)
	user := insertUser(t, pool, "o@x.test")

	_, err := repo.ListAddresses(ctx, user, routing.AddressQuery{Limit: 10, After: &listing.Position{ID: "not-a-uuid"}})
	assert.ErrorIs(t, err, routing.ErrNotFound, "a place that names no address")

	for _, limit := range []int{0, -1} {
		_, err := repo.ListAddresses(ctx, user, routing.AddressQuery{Limit: limit})
		require.Error(t, err, "limit %d would mean every address, in one answer", limit)
		assert.NotErrorIs(t, err, routing.ErrNotFound)
	}
}

// --- domains ----------------------------------------------------------------

// A user's claims are listed like their addresses: oldest first with the id
// breaking a tie, so that a listing read a page at a time returns each claim
// once even when many were made in the same instant.
func TestRoutingRepository_ListDomainsPagesThroughClaimsMadeAtTheSameInstant(t *testing.T) {
	if testing.Short() {
		t.Skip("requires docker")
	}
	pool := startPostgresPool(t)
	ctx := context.Background()
	repo := NewRoutingRepository(pool)
	user, other := insertUser(t, pool, "o@x.test"), insertUser(t, pool, "other@x.test")

	// Two instants, with more claims in each than a page holds.
	base := time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)
	const perInstant = 17
	var want []string
	instantOf := map[string]int{}
	for instant, prefix := range []string{"z", "a"} { // creation order is not name order
		var ids []string
		for i := range perInstant {
			d, err := repo.CreateDomain(ctx, user, fmt.Sprintf("%s%03d.test", prefix, i), fmt.Sprintf("tok-%s%d", prefix, i))
			require.NoError(t, err)
			ids = append(ids, d.ID)
			instantOf[d.ID] = instant
		}
		_, err := pool.Exec(ctx, `UPDATE domains SET created_at = $1 WHERE id = ANY($2::uuid[])`,
			base.Add(time.Duration(instant)*time.Microsecond), ids)
		require.NoError(t, err)
		want = append(want, ids...)
	}
	// Another account's claims, one of them on a name this user has too.
	_, err := repo.CreateDomain(ctx, other, "a000.test", "tok-other")
	require.NoError(t, err)

	readAll := func(limit int) []string {
		var got []string
		q := routing.DomainQuery{Limit: limit}
		for range 1000 {
			page, err := repo.ListDomains(ctx, user, q)
			require.NoError(t, err)
			require.LessOrEqual(t, len(page), limit)
			for _, d := range page {
				require.Equal(t, user, d.UserID, "a listing holds only its owner's claims")
				got = append(got, d.ID)
			}
			if len(page) < limit {
				return got
			}
			last := page[len(page)-1].Position()
			q.After = &last
		}
		t.Fatal("the listing never ends")
		return nil
	}

	for _, limit := range []int{1, 5, perInstant, perInstant + 1, 1000} {
		t.Run(fmt.Sprintf("pages of %d", limit), func(t *testing.T) {
			got := readAll(limit)
			assert.ElementsMatch(t, want, got, "every claim exactly once")
			for i := 1; i < len(got); i++ {
				assert.LessOrEqual(t, instantOf[got[i-1]], instantOf[got[i]], "oldest first, position %d", i)
			}
		})
	}
	assert.Equal(t, readAll(1000), readAll(3), "the same order every time, or a place in it would mean nothing")
}

func TestRoutingRepository_ListDomainsFindsAClaimByName(t *testing.T) {
	if testing.Short() {
		t.Skip("requires docker")
	}
	pool := startPostgresPool(t)
	ctx := context.Background()
	repo := NewRoutingRepository(pool)
	user, other := insertUser(t, pool, "o@x.test"), insertUser(t, pool, "other@x.test")
	mine, err := repo.CreateDomain(ctx, user, "example.com", "tok-mine")
	require.NoError(t, err)
	_, err = repo.CreateDomain(ctx, user, "example.org", "tok-org")
	require.NoError(t, err)
	_, err = repo.CreateDomain(ctx, other, "example.com", "tok-theirs")
	require.NoError(t, err)

	got, err := repo.ListDomains(ctx, user, routing.DomainQuery{Name: str("example.com"), Limit: 10})
	require.NoError(t, err)
	require.Len(t, got, 1, "the caller's claim on the name, and nobody else's")
	assert.Equal(t, mine.ID, got[0].ID)

	got, err = repo.ListDomains(ctx, user, routing.DomainQuery{Name: str("nobody.test"), Limit: 10})
	require.NoError(t, err)
	assert.Empty(t, got)

	// A name or a place the database cannot read names nothing.
	got, err = repo.ListDomains(ctx, user, routing.DomainQuery{Name: str("a\x00b"), Limit: 10})
	require.NoError(t, err)
	assert.Empty(t, got)
	got, err = repo.ListDomains(ctx, user, routing.DomainQuery{After: &listing.Position{CreatedAt: at, ID: "not-a-uuid"}, Limit: 10})
	require.NoError(t, err)
	assert.Empty(t, got)

	// No limit is a bug in the caller, not "everything".
	_, err = repo.ListDomains(ctx, user, routing.DomainQuery{})
	require.Error(t, err)
}
