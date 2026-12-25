package account

import (
	"context"
	"io"
	"log/slog"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type memRepo struct {
	lookupErr error
	users     map[string]User   // by email
	keys      map[string]APIKey // by hash
	touched   []string
}

func newMem() *memRepo { return &memRepo{users: map[string]User{}, keys: map[string]APIKey{}} }

func (m *memRepo) CreateUser(_ context.Context, email string) (User, error) {
	if _, ok := m.users[email]; ok {
		return User{}, ErrEmailTaken
	}
	u := User{ID: "u-" + email, Email: email}
	m.users[email] = u
	return u, nil
}
func (m *memRepo) CreateKey(_ context.Context, userID, name, hash string) (APIKey, error) {
	k := APIKey{ID: "k-" + hash[:8], UserID: userID, Name: name}
	m.keys[hash] = k
	return k, nil
}
func (m *memRepo) FindByKeyHash(_ context.Context, hash string) (User, APIKey, error) {
	if m.lookupErr != nil {
		return User{}, APIKey{}, m.lookupErr
	}
	k, ok := m.keys[hash]
	if !ok || k.RevokedAt != nil {
		return User{}, APIKey{}, ErrKeyNotFound
	}
	for _, u := range m.users {
		if u.ID == k.UserID {
			return u, k, nil
		}
	}
	return User{}, APIKey{}, ErrKeyNotFound
}
func (m *memRepo) TouchKey(_ context.Context, id string) error {
	m.touched = append(m.touched, id)
	return nil
}
func (m *memRepo) ListKeys(_ context.Context, userID string) ([]APIKey, error) {
	var out []APIKey
	for _, k := range m.keys {
		if k.UserID == userID && k.RevokedAt == nil {
			out = append(out, k)
		}
	}
	return out, nil
}
func (m *memRepo) RevokeKey(_ context.Context, userID, id string) error {
	for h, k := range m.keys {
		if k.ID == id && k.UserID == userID && k.RevokedAt == nil {
			now := k.CreatedAt
			k.RevokedAt = &now
			m.keys[h] = k
			return nil
		}
	}
	return ErrKeyNotFound
}

func uc(m *memRepo) *UseCase { return New(m, slog.New(slog.NewTextHandler(io.Discard, nil))) }

func TestRegister_ReturnsUserAndAPrefixedKeyStoredOnlyAsHash(t *testing.T) {
	m := newMem()
	u, key, err := uc(m).Register(context.Background(), " Owner@Example.COM ")
	require.NoError(t, err)
	assert.Equal(t, "owner@example.com", u.Email)
	assert.True(t, strings.HasPrefix(key, KeyPrefix))
	assert.GreaterOrEqual(t, len(key), len(KeyPrefix)+40)
	_, stored := m.keys[HashKey(key)]
	assert.True(t, stored, "repository must receive the hash, not the key")
	_, plain := m.keys[key]
	assert.False(t, plain)
	assert.Equal(t, "default", m.keys[HashKey(key)].Name)
}

func TestRegister_RejectsInvalidEmail(t *testing.T) {
	_, _, err := uc(newMem()).Register(context.Background(), "not-an-email")
	assert.ErrorIs(t, err, ErrInvalidEmail)
}

func TestRegister_PassesEmailTakenThrough(t *testing.T) {
	m := newMem()
	_, _, err := uc(m).Register(context.Background(), "a@b.test")
	require.NoError(t, err)
	_, _, err = uc(m).Register(context.Background(), "A@B.test")
	assert.ErrorIs(t, err, ErrEmailTaken)
}

func TestAuthenticate_PreservesLookupFailure(t *testing.T) {
	m := newMem()
	m.lookupErr = context.DeadlineExceeded
	_, _, err := uc(m).Authenticate(t.Context(), KeyPrefix+"test")
	require.ErrorIs(t, err, context.DeadlineExceeded)
}

func TestAuthenticate_AcceptsAValidKey(t *testing.T) {
	m := newMem()
	u, key, err := uc(m).Register(context.Background(), "a@b.test")
	require.NoError(t, err)
	got, k, err := uc(m).Authenticate(context.Background(), key)
	require.NoError(t, err)
	assert.Equal(t, u.ID, got.ID)
	assert.Equal(t, "default", k.Name)
}

func TestAuthenticate_UnknownRevokedAndMalformedAllYieldUnauthorized(t *testing.T) {
	m := newMem()
	u, key, err := uc(m).Register(context.Background(), "a@b.test")
	require.NoError(t, err)
	_, k, _ := uc(m).Authenticate(context.Background(), key)
	require.NoError(t, uc(m).RevokeKey(context.Background(), u.ID, k.ID))
	for _, in := range []string{key, "mv_doesnotexist", "", "Bearer x", strings.TrimPrefix(key, KeyPrefix)} {
		_, _, err := uc(m).Authenticate(context.Background(), in)
		assert.ErrorIs(t, err, ErrUnauthorized, in)
	}
}

func TestCreateKey_ValidatesNameAndReturnsPlaintextOnce(t *testing.T) {
	m := newMem()
	u, _, _ := uc(m).Register(context.Background(), "a@b.test")
	_, _, err := uc(m).CreateKey(context.Background(), u.ID, "   ")
	assert.ErrorIs(t, err, ErrInvalidKeyName)
	_, _, err = uc(m).CreateKey(context.Background(), u.ID, strings.Repeat("n", 101))
	assert.ErrorIs(t, err, ErrInvalidKeyName)
	k, plain, err := uc(m).CreateKey(context.Background(), u.ID, " ci ")
	require.NoError(t, err)
	assert.Equal(t, "ci", k.Name)
	assert.True(t, strings.HasPrefix(plain, KeyPrefix))
	keys, _ := uc(m).ListKeys(context.Background(), u.ID)
	assert.Len(t, keys, 2)
}

func TestNewKey_IsUniqueAndHighEntropy(t *testing.T) {
	a, ha, err := newKey()
	require.NoError(t, err)
	b, hb, err := newKey()
	require.NoError(t, err)
	assert.NotEqual(t, a, b)
	assert.NotEqual(t, ha, hb)
	assert.Equal(t, HashKey(a), ha)
	assert.Len(t, ha, 64)
}
