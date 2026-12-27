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

// An account with no key is one nobody can sign in to: there is no password
// and its email cannot be registered again. So the last key stays unless the
// caller says to take it anyway, which is how a leaked key that happens to be
// the only one is still cut off at once.
func TestAccountRepository_TheLastKeyIsRevokedOnlyWhenForced(t *testing.T) {
	if testing.Short() {
		t.Skip("requires docker")
	}
	pool := startPostgresPool(t)
	ctx := context.Background()
	repo := NewAccountRepository(pool)

	u, err := repo.CreateUserWithKey(ctx, "a@b.test", "default", "hash1")
	require.NoError(t, err)
	_, first, err := repo.FindByKeyHash(ctx, "hash1")
	require.NoError(t, err)
	second, err := repo.CreateKey(ctx, u.ID, "laptop", "hash2")
	require.NoError(t, err)

	require.NoError(t, repo.RevokeKey(ctx, u.ID, first.ID, false), "another key remains")

	require.ErrorIs(t, repo.RevokeKey(ctx, u.ID, second.ID, false), account.ErrLastKey)
	_, _, err = repo.FindByKeyHash(ctx, "hash2")
	require.NoError(t, err, "a refused revocation leaves the key working")

	require.NoError(t, repo.RevokeKey(ctx, u.ID, second.ID, true))
	keys, err := repo.ListKeys(ctx, u.ID, account.KeyQuery{Limit: 100})
	require.NoError(t, err)
	assert.Empty(t, keys)
}

// Whether a key is somebody's last is nobody else's to learn: an id that is
// not the caller's own live key is not found, as it was before.
func TestAccountRepository_TheLastKeyAnswerIsOnlyForItsOwner(t *testing.T) {
	if testing.Short() {
		t.Skip("requires docker")
	}
	pool := startPostgresPool(t)
	ctx := context.Background()
	repo := NewAccountRepository(pool)

	owner, err := repo.CreateUserWithKey(ctx, "a@b.test", "default", "hash1")
	require.NoError(t, err)
	_, only, err := repo.FindByKeyHash(ctx, "hash1")
	require.NoError(t, err)
	other, err := repo.CreateUserWithKey(ctx, "c@d.test", "default", "hash2")
	require.NoError(t, err)
	_, otherKey, err := repo.FindByKeyHash(ctx, "hash2")
	require.NoError(t, err)

	for _, force := range []bool{false, true} {
		assert.ErrorIs(t, repo.RevokeKey(ctx, other.ID, only.ID, force), account.ErrKeyNotFound, "force=%t", force)
		assert.ErrorIs(t, repo.RevokeKey(ctx, owner.ID, otherKey.ID, force), account.ErrKeyNotFound, "force=%t", force)
		assert.ErrorIs(t, repo.RevokeKey(ctx, owner.ID, "00000000-0000-0000-0000-000000000000", force),
			account.ErrKeyNotFound, "force=%t", force)
		assert.ErrorIs(t, repo.RevokeKey(ctx, owner.ID, "not-a-uuid", force), account.ErrKeyNotFound, "force=%t", force)
	}

	// A key already revoked is not found either, last or not.
	require.NoError(t, repo.RevokeKey(ctx, owner.ID, only.ID, true))
	assert.ErrorIs(t, repo.RevokeKey(ctx, owner.ID, only.ID, false), account.ErrKeyNotFound)
}

// Two requests, each revoking one of an account's last two keys, both see a
// second key when they look. Only one may go through: counting and revoking
// have to be one step, or the account ends with none.
func TestAccountRepository_TwoRevocationsCannotTakeTheLastTwoKeys(t *testing.T) {
	if testing.Short() {
		t.Skip("requires docker")
	}
	pool := startPostgresPool(t)
	ctx := context.Background()
	repo := NewAccountRepository(pool)

	const rounds = 40
	for round := range rounds {
		u, err := repo.CreateUserWithKey(ctx, fmt.Sprintf("u%d@b.test", round), "default", fmt.Sprintf("a%d", round))
		require.NoError(t, err)
		_, first, err := repo.FindByKeyHash(ctx, fmt.Sprintf("a%d", round))
		require.NoError(t, err)
		second, err := repo.CreateKey(ctx, u.ID, "laptop", fmt.Sprintf("b%d", round))
		require.NoError(t, err)

		var (
			wg    sync.WaitGroup
			start = make(chan struct{})
			errs  = make([]error, 2)
		)
		for i, id := range []string{first.ID, second.ID} {
			wg.Go(func() {
				<-start
				errs[i] = repo.RevokeKey(ctx, u.ID, id, false)
			})
		}
		close(start)
		wg.Wait()

		var revoked, refused int
		for _, err := range errs {
			switch {
			case err == nil:
				revoked++
			case assert.ErrorIs(t, err, account.ErrLastKey):
				refused++
			}
		}
		require.Equal(t, 1, revoked, "round %d: exactly one revocation goes through", round)
		require.Equal(t, 1, refused, "round %d: the other is told the key is the last", round)
		keys, err := repo.ListKeys(ctx, u.ID, account.KeyQuery{Limit: 100})
		require.NoError(t, err)
		require.Len(t, keys, 1, "round %d: the account keeps a key", round)
	}
}

// What the operator's key recovery starts from: the account an email names,
// and a plain "nobody" for one that names none.
func TestAccountRepository_FindUserByEmail(t *testing.T) {
	if testing.Short() {
		t.Skip("requires docker")
	}
	pool := startPostgresPool(t)
	ctx := context.Background()
	repo := NewAccountRepository(pool)

	u, err := repo.CreateUserWithKey(ctx, "a@b.test", "default", "hash1")
	require.NoError(t, err)
	_, err = repo.CreateUserWithKey(ctx, "c@d.test", "default", "hash2")
	require.NoError(t, err)

	got, err := repo.FindUserByEmail(ctx, "a@b.test")
	require.NoError(t, err)
	assert.Equal(t, u, got)

	_, err = repo.FindUserByEmail(ctx, "nobody@b.test")
	assert.ErrorIs(t, err, account.ErrUserNotFound)

	// An account with every key revoked is still found: it is the one that
	// needs finding.
	_, k, err := repo.FindByKeyHash(ctx, "hash1")
	require.NoError(t, err)
	require.NoError(t, repo.RevokeKey(ctx, u.ID, k.ID, true))
	got, err = repo.FindUserByEmail(ctx, "a@b.test")
	require.NoError(t, err)
	assert.Equal(t, u.ID, got.ID)
}
