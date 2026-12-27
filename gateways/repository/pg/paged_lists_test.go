package pg

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/mailvault/mailvault/domain/account"
	"github.com/mailvault/mailvault/domain/endpoint"
	"github.com/mailvault/mailvault/internal/listing"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Endpoints and API keys are listed like domains and addresses: oldest first
// with the id breaking a tie, so that a listing read a page at a time
// returns each item once even when many were created in the same instant.

// atTwoInstants moves the rows of table named by ids to base, the first
// half, and a microsecond later, the second: more rows in each instant than
// a small page holds.
func atTwoInstants(t *testing.T, pool *pgxpool.Pool, table string, ids []string) (instantOf map[string]int) {
	t.Helper()
	base := time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)
	half := len(ids) / 2
	instantOf = map[string]int{}
	for instant, part := range [][]string{ids[:half], ids[half:]} {
		_, err := pool.Exec(context.Background(),
			`UPDATE `+table+` SET created_at = $1 WHERE id = ANY($2::uuid[])`,
			base.Add(time.Duration(instant)*time.Microsecond), part)
		require.NoError(t, err)
		for _, id := range part {
			instantOf[id] = instant
		}
	}
	return instantOf
}

// readEveryPage reads a listing limit items at a time, each page starting
// after the last item of the one before, and returns the ids in the order
// read.
func readEveryPage(t *testing.T, limit int, page func(after *listing.Position) (ids []string, last listing.Position)) []string {
	t.Helper()
	var got []string
	var after *listing.Position
	for range 1000 {
		ids, last := page(after)
		require.LessOrEqual(t, len(ids), limit)
		got = append(got, ids...)
		if len(ids) < limit {
			return got
		}
		after = &last
	}
	t.Fatal("the listing never ends")
	return nil
}

func requireOldestFirstEachOnce(t *testing.T, want, got []string, instantOf map[string]int) {
	t.Helper()
	assert.ElementsMatch(t, want, got, "every item exactly once")
	for i := 1; i < len(got); i++ {
		assert.LessOrEqual(t, instantOf[got[i-1]], instantOf[got[i]], "oldest first, position %d", i)
	}
}

func TestEndpointRepository_ListPagesThroughEndpointsCreatedAtTheSameInstant(t *testing.T) {
	if testing.Short() {
		t.Skip("requires docker")
	}
	pool := startPostgresPool(t)
	ctx := context.Background()
	repo := NewEndpointRepository(pool)
	user, other := insertUser(t, pool, "o@x.test"), insertUser(t, pool, "other@x.test")

	create := func(userID, name string) string {
		e, err := repo.Create(ctx, endpoint.Endpoint{
			UserID: userID, Name: name, URL: "https://hooks.example.test/" + name,
			Format: endpoint.FormatRaw, State: endpoint.StatePending, VerifyToken: "tok-" + name,
		})
		require.NoError(t, err)
		return e.ID
	}
	var want []string
	for i := range 34 {
		// Creation order is not name order: the names count down.
		want = append(want, create(user, fmt.Sprintf("n%03d", 99-i)))
	}
	instantOf := atTwoInstants(t, pool, "endpoints", want)
	create(other, "n099") // another account's, under a name this user has too

	readAll := func(limit int) []string {
		return readEveryPage(t, limit, func(after *listing.Position) ([]string, listing.Position) {
			page, err := repo.List(ctx, user, endpoint.Query{After: after, Limit: limit})
			require.NoError(t, err)
			var ids []string
			var last listing.Position
			for _, e := range page {
				require.Equal(t, user, e.UserID, "a listing holds only its owner's endpoints")
				ids, last = append(ids, e.ID), e.Position()
			}
			return ids, last
		})
	}
	for _, limit := range []int{1, 5, 17, 18, 1000} {
		t.Run(fmt.Sprintf("pages of %d", limit), func(t *testing.T) {
			requireOldestFirstEachOnce(t, want, readAll(limit), instantOf)
		})
	}
	assert.Equal(t, readAll(1000), readAll(3), "the same order every time, or a place in it would mean nothing")

	// A place the database cannot read names nothing.
	got, err := repo.List(ctx, user, endpoint.Query{After: &listing.Position{ID: "not-a-uuid"}, Limit: 10})
	require.NoError(t, err)
	assert.Empty(t, got)

	// No limit is a bug in the caller, not "everything".
	for _, limit := range []int{0, -1} {
		_, err = repo.List(ctx, user, endpoint.Query{Limit: limit})
		require.Error(t, err, "limit %d would mean every endpoint, in one answer", limit)
	}
}

func TestAccountRepository_ListKeysPagesThroughKeysCreatedAtTheSameInstant(t *testing.T) {
	if testing.Short() {
		t.Skip("requires docker")
	}
	pool := startPostgresPool(t)
	ctx := context.Background()
	repo := NewAccountRepository(pool)
	user, err := repo.CreateUserWithKey(ctx, "o@x.test", "default", "hash-first")
	require.NoError(t, err)
	other, err := repo.CreateUserWithKey(ctx, "other@x.test", "default", "hash-other")
	require.NoError(t, err)

	first, err := repo.ListKeys(ctx, user.ID, account.KeyQuery{Limit: 10})
	require.NoError(t, err)
	require.Len(t, first, 1)
	want := []string{first[0].ID}
	for i := range 33 {
		k, err := repo.CreateKey(ctx, user.ID, fmt.Sprintf("k%03d", 99-i), fmt.Sprintf("hash-%d", i))
		require.NoError(t, err)
		want = append(want, k.ID)
	}
	instantOf := atTwoInstants(t, pool, "api_keys", want)

	// A revoked key is in no page, and leaves no gap that ends a listing.
	revoked := want[20]
	require.NoError(t, repo.RevokeKey(ctx, user.ID, revoked, false))
	want = append(want[:20:20], want[21:]...)

	readAll := func(limit int) []string {
		return readEveryPage(t, limit, func(after *listing.Position) ([]string, listing.Position) {
			page, err := repo.ListKeys(ctx, user.ID, account.KeyQuery{After: after, Limit: limit})
			require.NoError(t, err)
			var ids []string
			var last listing.Position
			for _, k := range page {
				require.Equal(t, user.ID, k.UserID, "a listing holds only its owner's keys")
				require.NotEqual(t, revoked, k.ID)
				ids, last = append(ids, k.ID), k.Position()
			}
			return ids, last
		})
	}
	for _, limit := range []int{1, 5, 17, 1000} {
		t.Run(fmt.Sprintf("pages of %d", limit), func(t *testing.T) {
			requireOldestFirstEachOnce(t, want, readAll(limit), instantOf)
		})
	}

	theirs, err := repo.ListKeys(ctx, other.ID, account.KeyQuery{Limit: 1000})
	require.NoError(t, err)
	assert.Len(t, theirs, 1)

	got, err := repo.ListKeys(ctx, user.ID, account.KeyQuery{After: &listing.Position{ID: "not-a-uuid"}, Limit: 10})
	require.NoError(t, err)
	assert.Empty(t, got)

	for _, limit := range []int{0, -1} {
		_, err = repo.ListKeys(ctx, user.ID, account.KeyQuery{Limit: limit})
		require.Error(t, err, "limit %d would mean every key, in one answer", limit)
	}
}
