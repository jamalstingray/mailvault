package pg

import (
	"context"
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

	u, err := repo.CreateUser(ctx, "a@b.test")
	require.NoError(t, err)
	_, err = repo.CreateUser(ctx, "a@b.test")
	assert.ErrorIs(t, err, account.ErrEmailTaken)

	k, err := repo.CreateKey(ctx, u.ID, "default", "hash1")
	require.NoError(t, err)
	gotU, gotK, err := repo.FindByKeyHash(ctx, "hash1")
	require.NoError(t, err)
	assert.Equal(t, u.ID, gotU.ID)
	assert.Equal(t, k.ID, gotK.ID)

	require.NoError(t, repo.TouchKey(ctx, k.ID))
	keys, err := repo.ListKeys(ctx, u.ID)
	require.NoError(t, err)
	require.Len(t, keys, 1)
	assert.NotNil(t, keys[0].LastUsedAt)

	other, _ := repo.CreateUser(ctx, "c@d.test")
	assert.ErrorIs(t, repo.RevokeKey(ctx, other.ID, k.ID), account.ErrKeyNotFound, "not the owner")
	require.NoError(t, repo.RevokeKey(ctx, u.ID, k.ID))
	assert.ErrorIs(t, repo.RevokeKey(ctx, u.ID, k.ID), account.ErrKeyNotFound, "already revoked")
	_, _, err = repo.FindByKeyHash(ctx, "hash1")
	assert.ErrorIs(t, err, account.ErrKeyNotFound, "revoked keys are not found")
	keys, _ = repo.ListKeys(ctx, u.ID)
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

	u, err := repo.CreateUser(ctx, "a@b.test")
	require.NoError(t, err)

	const garbage = "not-a-uuid"
	assert.ErrorIs(t, repo.RevokeKey(ctx, u.ID, garbage), account.ErrKeyNotFound)
	assert.ErrorIs(t, repo.TouchKey(ctx, garbage), account.ErrKeyNotFound)
}
