package pg

import (
	"context"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/mailvault/mailvault/domain/account"
)

// AccountRepository implements account.Repository over PostgreSQL.
//
// api_keys.id is a UUID column, so a key id that is not a UUID makes
// Postgres fail to parse the parameter (22P02). TouchKey and RevokeKey map
// that to account.ErrKeyNotFound for the same reason RoutingRepository maps
// it to ErrNotFound: an id that cannot name a key names none of this user's,
// and an unmapped 22P02 was a 500 logging a caller-chosen string.
type AccountRepository struct {
	pool *pgxpool.Pool
}

// Compile-time proof that the gateway satisfies the domain's interface.
// Without this, a signature drift would only surface at the wiring site in
// app/api.
var _ account.Repository = (*AccountRepository)(nil)

// NewAccountRepository builds the repository.
func NewAccountRepository(pool *pgxpool.Pool) *AccountRepository {
	return &AccountRepository{pool: pool}
}

// One statement, so one atomic write: Postgres applies both inserts or
// neither, with no transaction for this code to forget to roll back. The
// user never exists without the key, not even for the duration of a second
// round trip.
const createUserWithKeySQL = `
WITH new_user AS (
    INSERT INTO users (email)
    VALUES ($1)
    RETURNING id, email, created_at
), first_key AS (
    INSERT INTO api_keys (user_id, name, hash)
    SELECT id, $2, $3 FROM new_user
)
SELECT id::text, email, created_at FROM new_user`

// CreateUserWithKey registers a new user together with its first API key.
// It maps a violation of users_email_key to account.ErrEmailTaken; any other
// failure, including one writing the key, leaves neither row.
func (r *AccountRepository) CreateUserWithKey(ctx context.Context, email, keyName, keyHash string) (account.User, error) {
	var u account.User
	err := r.pool.QueryRow(ctx, createUserWithKeySQL, email, keyName, keyHash).Scan(&u.ID, &u.Email, &u.CreatedAt)
	switch {
	case isUniqueViolation(err, "users_email_key"):
		return account.User{}, account.ErrEmailTaken
	case err != nil:
		return account.User{}, fmt.Errorf("creating user with its first key: %w", err)
	}
	return u, nil
}

const createKeySQL = `
INSERT INTO api_keys (user_id, name, hash)
VALUES ($1, $2, $3)
RETURNING id::text, user_id::text, name, created_at, last_used_at, revoked_at`

// CreateKey inserts a new API key for userID.
func (r *AccountRepository) CreateKey(ctx context.Context, userID, name, hash string) (account.APIKey, error) {
	var k account.APIKey
	err := r.pool.QueryRow(ctx, createKeySQL, userID, name, hash).
		Scan(&k.ID, &k.UserID, &k.Name, &k.CreatedAt, &k.LastUsedAt, &k.RevokedAt)
	if err != nil {
		return account.APIKey{}, fmt.Errorf("creating api key: %w", err)
	}
	return k, nil
}

// findByKeyHashSQL joins users so a single round trip resolves both the
// owning user and the key. revoked_at IS NULL is part of the WHERE clause,
// not a post-hoc check, so a revoked key is indistinguishable from a hash
// that never existed.
const findByKeyHashSQL = `
SELECT
    u.id::text, u.email, u.created_at,
    k.id::text, k.user_id::text, k.name, k.created_at, k.last_used_at, k.revoked_at
FROM api_keys k
JOIN users u ON u.id = k.user_id
WHERE k.hash = $1 AND k.revoked_at IS NULL`

// FindByKeyHash resolves a bearer key hash to its owning user and key.
func (r *AccountRepository) FindByKeyHash(ctx context.Context, hash string) (account.User, account.APIKey, error) {
	var (
		u account.User
		k account.APIKey
	)
	err := r.pool.QueryRow(ctx, findByKeyHashSQL, hash).Scan(
		&u.ID, &u.Email, &u.CreatedAt,
		&k.ID, &k.UserID, &k.Name, &k.CreatedAt, &k.LastUsedAt, &k.RevokedAt,
	)
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		return account.User{}, account.APIKey{}, account.ErrKeyNotFound
	case err != nil:
		return account.User{}, account.APIKey{}, fmt.Errorf("finding key by hash: %w", err)
	}
	return u, k, nil
}

const touchKeySQL = `UPDATE api_keys SET last_used_at = now() WHERE id = $1`

// TouchKey records that keyID was just used to authenticate.
func (r *AccountRepository) TouchKey(ctx context.Context, keyID string) error {
	_, err := r.pool.Exec(ctx, touchKeySQL, keyID)
	switch {
	case isInvalidTextRepresentation(err):
		return account.ErrKeyNotFound
	case err != nil:
		return fmt.Errorf("touching key: %w", err)
	}
	return nil
}

const listKeysSQL = `
SELECT id::text, user_id::text, name, created_at, last_used_at, revoked_at
FROM api_keys
WHERE user_id = $1 AND revoked_at IS NULL
ORDER BY created_at`

// ListKeys returns userID's non-revoked API keys.
func (r *AccountRepository) ListKeys(ctx context.Context, userID string) ([]account.APIKey, error) {
	rows, err := r.pool.Query(ctx, listKeysSQL, userID)
	if err != nil {
		return nil, fmt.Errorf("listing keys: %w", err)
	}
	defer rows.Close()

	var keys []account.APIKey
	for rows.Next() {
		var k account.APIKey
		if err := rows.Scan(&k.ID, &k.UserID, &k.Name, &k.CreatedAt, &k.LastUsedAt, &k.RevokedAt); err != nil {
			return nil, fmt.Errorf("scanning key: %w", err)
		}
		keys = append(keys, k)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("listing keys: %w", err)
	}
	return keys, nil
}

const revokeKeySQL = `
UPDATE api_keys SET revoked_at = now()
WHERE id = $1 AND user_id = $2 AND revoked_at IS NULL`

// RevokeKey revokes keyID, provided it belongs to userID and isn't already
// revoked; either mismatch reports ErrKeyNotFound.
func (r *AccountRepository) RevokeKey(ctx context.Context, userID, keyID string) error {
	tag, err := r.pool.Exec(ctx, revokeKeySQL, keyID, userID)
	switch {
	case isInvalidTextRepresentation(err):
		return account.ErrKeyNotFound
	case err != nil:
		return fmt.Errorf("revoking key: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return account.ErrKeyNotFound
	}
	return nil
}
