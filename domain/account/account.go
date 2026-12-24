// Package account holds the business logic for users and their bearer API
// keys: registration, authentication, and key lifecycle. The REST API is the
// only consumer of bearer keys, so this package owns the one place a
// plaintext key exists — at creation, on its way back to the caller — and
// makes sure it never travels any further: the repository, and every log
// line this package writes, sees only the SHA-256 hash.
//
// The package knows nothing about HTTP and nothing about SQL. The protocol
// layer (app/api) translates Authenticate's outcome into a 401; the gateway
// layer (gateways/repository/pg) implements Repository. This mirrors
// domain/forward: a data provider or transport can change without touching
// this package.
package account

import (
	"context"
	"log/slog"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/mailvault/mailvault/internal/mailaddr"
)

// maxKeyNameRunes bounds API key names. Runes, not bytes, are counted: a
// name is a label a human typed and reads back, so the limit should track
// what they see, not UTF-8's variable encoding of it.
const maxKeyNameRunes = 100

// User is an account holder.
type User struct {
	ID        string
	Email     string
	CreatedAt time.Time
}

// APIKey is one bearer credential belonging to a User. Only its hash is ever
// persisted; APIKey itself never carries the plaintext.
type APIKey struct {
	ID         string
	UserID     string
	Name       string
	CreatedAt  time.Time
	LastUsedAt *time.Time
	RevokedAt  *time.Time
}

// Repository is the persistence this use case needs for users and keys.
type Repository interface {
	// CreateUser returns ErrEmailTaken if email is already registered.
	CreateUser(ctx context.Context, email string) (User, error)
	CreateKey(ctx context.Context, userID, name, hash string) (APIKey, error)
	// FindByKeyHash returns ErrKeyNotFound for an unknown hash and for a
	// revoked key alike: a revoked key must be indistinguishable from one
	// that never existed.
	FindByKeyHash(ctx context.Context, hash string) (User, APIKey, error)
	TouchKey(ctx context.Context, keyID string) error
	// ListKeys excludes revoked keys.
	ListKeys(ctx context.Context, userID string) ([]APIKey, error)
	// RevokeKey returns ErrKeyNotFound when keyID is not owned by userID or
	// is already revoked.
	RevokeKey(ctx context.Context, userID, keyID string) error
}

// UseCase implements account registration, authentication, and API key
// management.
type UseCase struct {
	repo Repository
	log  *slog.Logger
}

// New builds a UseCase around repo, logging through log.
func New(repo Repository, log *slog.Logger) *UseCase {
	return &UseCase{repo: repo, log: log}
}

// Register creates a new user and its first API key, named "default". The
// plaintext key is returned exactly once; only its hash reaches repo.
func (uc *UseCase) Register(ctx context.Context, email string) (User, string, error) {
	normalized, err := mailaddr.Normalize(email)
	if err != nil {
		return User{}, "", ErrInvalidEmail
	}

	user, err := uc.repo.CreateUser(ctx, normalized)
	if err != nil {
		return User{}, "", err
	}

	plaintext, hash, err := newKey()
	if err != nil {
		return User{}, "", err
	}

	if _, err := uc.repo.CreateKey(ctx, user.ID, "default", hash); err != nil {
		return User{}, "", err
	}

	uc.log.InfoContext(ctx, "account registered", "user_id", user.ID)
	return user, plaintext, nil
}

// Authenticate resolves a bearer key to its User and APIKey. Every failure —
// a missing prefix, an unknown hash, or a revoked key — returns the same
// ErrUnauthorized with no distinguishable difference in the returned error;
// the underlying cause is logged at Debug only, never returned, so callers
// can't use response shape to probe which keys exist.
func (uc *UseCase) Authenticate(ctx context.Context, key string) (User, APIKey, error) {
	if !strings.HasPrefix(key, KeyPrefix) {
		uc.log.DebugContext(ctx, "authenticate: missing key prefix")
		return User{}, APIKey{}, ErrUnauthorized
	}

	user, apiKey, err := uc.repo.FindByKeyHash(ctx, HashKey(key))
	if err != nil {
		uc.log.DebugContext(ctx, "authenticate: key not found", "error", err)
		return User{}, APIKey{}, ErrUnauthorized
	}

	return user, apiKey, nil
}

// TouchKey records that keyID was just used to authenticate.
func (uc *UseCase) TouchKey(ctx context.Context, keyID string) error {
	return uc.repo.TouchKey(ctx, keyID)
}

// CreateKey adds a new named API key for userID. The plaintext key is
// returned exactly once; only its hash reaches repo.
func (uc *UseCase) CreateKey(ctx context.Context, userID, name string) (APIKey, string, error) {
	name = strings.TrimSpace(name)
	if name == "" || utf8.RuneCountInString(name) > maxKeyNameRunes {
		return APIKey{}, "", ErrInvalidKeyName
	}

	plaintext, hash, err := newKey()
	if err != nil {
		return APIKey{}, "", err
	}

	apiKey, err := uc.repo.CreateKey(ctx, userID, name, hash)
	if err != nil {
		return APIKey{}, "", err
	}

	uc.log.InfoContext(ctx, "api key created", "user_id", userID, "key_id", apiKey.ID)
	return apiKey, plaintext, nil
}

// ListKeys returns userID's non-revoked API keys.
func (uc *UseCase) ListKeys(ctx context.Context, userID string) ([]APIKey, error) {
	return uc.repo.ListKeys(ctx, userID)
}

// RevokeKey revokes keyID, provided it belongs to userID and isn't already
// revoked.
func (uc *UseCase) RevokeKey(ctx context.Context, userID, keyID string) error {
	if err := uc.repo.RevokeKey(ctx, userID, keyID); err != nil {
		return err
	}
	uc.log.InfoContext(ctx, "api key revoked", "user_id", userID, "key_id", keyID)
	return nil
}
