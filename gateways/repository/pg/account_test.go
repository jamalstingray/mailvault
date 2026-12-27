package pg

import (
	"context"
	"fmt"
	"sync"
	"testing"

	"github.com/mailvault/mailvault/domain/account"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestAccountRepository_RoundTrip(t *testing.T) {
	if testing.Short() {
		t.Skip("requires docker")
	}
	pool := startPostgresPool(t)
	ctx := context.Background()
	repo := NewAccountRepository(pool)

	u, err := repo.CreateUserWithKey(ctx, "a@b.test", "default", "hash1")
	require.NoError(t, err)
	_, err = repo.CreateUserWithKey(ctx, "a@b.test", "default", "hash2")
	assert.ErrorIs(t, err, account.ErrEmailTaken)
	_, _, err = repo.FindByKeyHash(ctx, "hash2")
	assert.ErrorIs(t, err, account.ErrKeyNotFound, "a refused registration must not leave its key behind")

	// Registration created the first key, under the name it was given.
	gotU, k, err := repo.FindByKeyHash(ctx, "hash1")
	require.NoError(t, err)
	assert.Equal(t, u.ID, gotU.ID)
	assert.Equal(t, "a@b.test", gotU.Email)
	assert.Equal(t, u.ID, k.UserID)
	assert.Equal(t, "default", k.Name)

	require.NoError(t, repo.TouchKey(ctx, k.ID))
	keys, err := repo.ListKeys(ctx, u.ID, account.KeyQuery{Limit: 100})
	require.NoError(t, err)
	require.Len(t, keys, 1)
	assert.NotNil(t, keys[0].LastUsedAt)

	// A further key for the same user goes through CreateKey.
	second, err := repo.CreateKey(ctx, u.ID, "laptop", "hash3")
	require.NoError(t, err)
	_, gotSecond, err := repo.FindByKeyHash(ctx, "hash3")
	require.NoError(t, err)
	assert.Equal(t, second.ID, gotSecond.ID)
	require.NoError(t, repo.RevokeKey(ctx, u.ID, second.ID, false))

	other, err := repo.CreateUserWithKey(ctx, "c@d.test", "default", "hash4")
	require.NoError(t, err)
	assert.ErrorIs(t, repo.RevokeKey(ctx, other.ID, k.ID, false), account.ErrKeyNotFound, "not the owner")
	require.NoError(t, repo.RevokeKey(ctx, u.ID, k.ID, true), "the last key, so it has to be forced")
	assert.ErrorIs(t, repo.RevokeKey(ctx, u.ID, k.ID, true), account.ErrKeyNotFound, "already revoked")
	_, _, err = repo.FindByKeyHash(ctx, "hash1")
	assert.ErrorIs(t, err, account.ErrKeyNotFound, "revoked keys are not found")
	keys, _ = repo.ListKeys(ctx, u.ID, account.KeyQuery{Limit: 100})
	assert.Empty(t, keys)
}

// TestAccountRepository_GarbageKeyIDIsNotFound is TestRoutingRepository_
// GarbageIDsAreNotFound's sibling for api_keys.id: a non-UUID key id raises
// Postgres 22P02, which unmapped became a 500 carrying the caller's own
// string into the log. An id that cannot name a key is ErrKeyNotFound, the
// same answer an unknown or revoked key gets.
func TestAccountRepository_GarbageKeyIDIsNotFound(t *testing.T) {
	if testing.Short() {
		t.Skip("requires docker")
	}
	pool := startPostgresPool(t)
	ctx := context.Background()
	repo := NewAccountRepository(pool)

	u, err := repo.CreateUserWithKey(ctx, "a@b.test", "default", "hash1")
	require.NoError(t, err)

	const garbage = "not-a-uuid"
	assert.ErrorIs(t, repo.RevokeKey(ctx, u.ID, garbage, false), account.ErrKeyNotFound)
	assert.ErrorIs(t, repo.TouchKey(ctx, garbage), account.ErrKeyNotFound)
}

// countRows runs a COUNT(*) query, for tests asserting what a write left
// behind rather than what it returned.
func countRows(t *testing.T, repo *AccountRepository, query string, args ...any) int {
	t.Helper()
	var n int
	require.NoError(t, repo.pool.QueryRow(context.Background(), query, args...).Scan(&n))
	return n
}

// TestAccountRepository_RegistrationIsAllOrNothing fails the second of the
// two rows a registration writes, by reusing a key hash the schema requires
// to be unique. The user row must not survive it: it would hold the email
// with no key that could ever authenticate as it, and a retry would be told
// the email is taken.
func TestAccountRepository_RegistrationIsAllOrNothing(t *testing.T) {
	if testing.Short() {
		t.Skip("requires docker")
	}
	pool := startPostgresPool(t)
	ctx := context.Background()
	repo := NewAccountRepository(pool)

	_, err := repo.CreateUserWithKey(ctx, "first@b.test", "default", "hash-in-use")
	require.NoError(t, err)

	_, err = repo.CreateUserWithKey(ctx, "second@b.test", "default", "hash-in-use")
	require.Error(t, err)
	assert.NotErrorIs(t, err, account.ErrEmailTaken, "the email was free: this is not the caller's mistake")
	assert.Equal(t, 0, countRows(t, repo, `SELECT count(*) FROM users WHERE email = $1`, "second@b.test"),
		"a registration that could not write its key must leave no user")

	// The same email registers normally once the key can be written.
	u, err := repo.CreateUserWithKey(ctx, "second@b.test", "default", "hash-fresh")
	require.NoError(t, err)
	gotU, _, err := repo.FindByKeyHash(ctx, "hash-fresh")
	require.NoError(t, err)
	assert.Equal(t, u.ID, gotU.ID)
}

// TestAccountRepository_ConcurrentRegistrationsOfOneEmailLetOneThrough races
// registrations of a single email on separate connections. One wins; every
// other is told the email is taken and leaves nothing, so the account ends
// with exactly the winner's key.
func TestAccountRepository_ConcurrentRegistrationsOfOneEmailLetOneThrough(t *testing.T) {
	if testing.Short() {
		t.Skip("requires docker")
	}
	pool := startPostgresPool(t)
	ctx := context.Background()
	repo := NewAccountRepository(pool)

	const racers = 16
	var (
		wg    sync.WaitGroup
		start = make(chan struct{})
		errs  = make([]error, racers)
	)
	for i := range racers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			_, errs[i] = repo.CreateUserWithKey(ctx, "raced@b.test", "default", fmt.Sprintf("hash-%d", i))
		}()
	}
	close(start)
	wg.Wait()

	winner := -1
	for i, err := range errs {
		if err == nil {
			require.Equal(t, -1, winner, "racers %d and %d both registered the email", winner, i)
			winner = i
			continue
		}
		require.ErrorIs(t, err, account.ErrEmailTaken, "racer %d", i)
	}
	require.NotEqual(t, -1, winner, "nobody registered the email")

	assert.Equal(t, 1, countRows(t, repo, `SELECT count(*) FROM users WHERE email = $1`, "raced@b.test"))
	assert.Equal(t, 1, countRows(t, repo,
		`SELECT count(*) FROM api_keys k JOIN users u ON u.id = k.user_id WHERE u.email = $1`, "raced@b.test"))
	assert.Equal(t, 1, countRows(t, repo, `SELECT count(*) FROM api_keys`), "a losing racer left its key behind")
	gotU, _, err := repo.FindByKeyHash(ctx, fmt.Sprintf("hash-%d", winner))
	require.NoError(t, err)
	assert.Equal(t, "raced@b.test", gotU.Email)
}
