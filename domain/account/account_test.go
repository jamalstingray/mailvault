package account

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type memRepo struct {
	lookupErr error
	// keyWriteErrs is consumed one error per key write, so a test can fail
	// the first attempt and let the retry through.
	keyWriteErrs []error
	users        map[string]User   // by email
	keys         map[string]APIKey // by hash
	touched      []string
}

func newMem() *memRepo { return &memRepo{users: map[string]User{}, keys: map[string]APIKey{}} }

// CreateUserWithKey is all or nothing, like the real one: a key write that
// fails leaves no user.
func (m *memRepo) CreateUserWithKey(_ context.Context, email, keyName, keyHash string) (User, error) {
	if _, ok := m.users[email]; ok {
		return User{}, ErrEmailTaken
	}
	if len(m.keyWriteErrs) > 0 {
		err := m.keyWriteErrs[0]
		m.keyWriteErrs = m.keyWriteErrs[1:]
		if err != nil {
			return User{}, err
		}
	}
	u := User{ID: "u-" + email, Email: email}
	m.users[email] = u
	m.keys[keyHash] = APIKey{ID: "k-" + keyHash[:8], UserID: u.ID, Name: keyName}
	return u, nil
}
func (m *memRepo) FindUserByEmail(_ context.Context, email string) (User, error) {
	u, ok := m.users[email]
	if !ok {
		return User{}, ErrUserNotFound
	}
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
func (m *memRepo) ListKeys(_ context.Context, userID string, _ KeyQuery) ([]APIKey, error) {
	var out []APIKey
	for _, k := range m.keys {
		if k.UserID == userID && k.RevokedAt == nil {
			out = append(out, k)
		}
	}
	return out, nil
}
func (m *memRepo) RevokeKey(_ context.Context, userID, id string, force bool) error {
	live := 0
	for _, k := range m.keys {
		if k.UserID == userID && k.RevokedAt == nil {
			live++
		}
	}
	for h, k := range m.keys {
		if k.ID == id && k.UserID == userID && k.RevokedAt == nil {
			if live == 1 && !force {
				return ErrLastKey
			}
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

// TestRegister_AFailedKeyWriteLeavesNothingBehind: registration writes a
// user and its first key. If the key cannot be written, the caller is told
// registration failed and has no key, so an account must not exist either:
// it would hold the email, with no credential that could ever reach it, and
// trying again would say the email is taken.
func TestRegister_AFailedKeyWriteLeavesNothingBehind(t *testing.T) {
	m := newMem()
	m.keyWriteErrs = []error{errors.New("connection reset")}

	_, _, err := uc(m).Register(context.Background(), "a@b.test")
	require.Error(t, err)
	assert.Empty(t, m.users, "no user without a key")
	assert.Empty(t, m.keys)

	user, key, err := uc(m).Register(context.Background(), "a@b.test")
	require.NoError(t, err, "the same email must be registrable once the fault has passed")
	gotUser, _, err := uc(m).Authenticate(context.Background(), key)
	require.NoError(t, err)
	assert.Equal(t, user.ID, gotUser.ID)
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
	require.NoError(t, uc(m).RevokeKey(context.Background(), u.ID, k.ID, true))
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
	keys, _ := uc(m).ListKeys(context.Background(), u.ID, KeyQuery{Limit: 100})
	assert.Len(t, keys, 2)
}

// A key's name is a label for a person to read. A control character in one
// has no use, and two of them cannot even be stored: Postgres refuses a NUL
// and bytes that are not UTF-8, which reached the caller as a server error.
func TestCreateKey_RefusesANameThatIsNotPrintableText(t *testing.T) {
	m := newMem()
	u, _, _ := uc(m).Register(context.Background(), "a@b.test")
	for name, in := range map[string]string{
		"a NUL":                    "lap\x00top",
		"only a NUL":               "\x00",
		"an escape":                "\x1b[31mred",
		"a newline":                "one\ntwo",
		"a C1 control":             "csi\u009b",
		"a byte that is not UTF-8": "lap\xfftop",
	} {
		_, _, err := uc(m).CreateKey(context.Background(), u.ID, in)
		assert.ErrorIs(t, err, ErrInvalidKeyName, name)
	}
	keys, _ := uc(m).ListKeys(context.Background(), u.ID, KeyQuery{Limit: 100})
	assert.Len(t, keys, 1, "a refused name must not create a key")

	for _, in := range []string{"laptop", "CI — produção", "ノート", "a b"} {
		_, _, err := uc(m).CreateKey(context.Background(), u.ID, in)
		assert.NoError(t, err, in)
	}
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

// The last key is the repository's to protect, because only it can count and
// revoke in one step. What the use case owes is to carry the caller's choice
// down unchanged and the refusal back up as the sentinel the API maps.
func TestRevokeKey_TheLastKeyGoesOnlyWhenForced(t *testing.T) {
	m := newMem()
	u, key, err := uc(m).Register(context.Background(), "a@b.test")
	require.NoError(t, err)
	_, k, err := uc(m).Authenticate(context.Background(), key)
	require.NoError(t, err)

	require.ErrorIs(t, uc(m).RevokeKey(context.Background(), u.ID, k.ID, false), ErrLastKey)
	_, _, err = uc(m).Authenticate(context.Background(), key)
	require.NoError(t, err, "a refused revocation leaves the key working")

	require.NoError(t, uc(m).RevokeKey(context.Background(), u.ID, k.ID, true))
	_, _, err = uc(m).Authenticate(context.Background(), key)
	assert.ErrorIs(t, err, ErrUnauthorized)
}

// An account that has lost every key has one way back: whoever operates the
// server issues it a new one. The key belongs to the account the email
// names, however the operator typed it, and nothing the account already had
// is touched.
func TestIssueKey_GivesARegisteredEmailANewKeyAndLeavesTheOthers(t *testing.T) {
	m := newMem()
	u, first, err := uc(m).Register(context.Background(), "owner@example.com")
	require.NoError(t, err)

	got, k, plaintext, err := uc(m).IssueKey(context.Background(), " Owner@Example.COM ", " recovery ")
	require.NoError(t, err)
	assert.Equal(t, u.ID, got.ID)
	assert.Equal(t, "owner@example.com", got.Email)
	assert.Equal(t, "recovery", k.Name)
	assert.True(t, strings.HasPrefix(plaintext, KeyPrefix))
	_, stored := m.keys[HashKey(plaintext)]
	assert.True(t, stored, "repository must receive the hash, not the key")

	for _, key := range []string{plaintext, first} {
		who, _, err := uc(m).Authenticate(context.Background(), key)
		require.NoError(t, err)
		assert.Equal(t, u.ID, who.ID)
	}
}

// It is also the way back for an account whose only key was revoked.
func TestIssueKey_ReachesAnAccountWithNoKeyLeft(t *testing.T) {
	m := newMem()
	u, first, err := uc(m).Register(context.Background(), "owner@example.com")
	require.NoError(t, err)
	_, k, err := uc(m).Authenticate(context.Background(), first)
	require.NoError(t, err)
	require.NoError(t, uc(m).RevokeKey(context.Background(), u.ID, k.ID, true))

	_, _, plaintext, err := uc(m).IssueKey(context.Background(), "owner@example.com", "recovery")
	require.NoError(t, err)
	who, _, err := uc(m).Authenticate(context.Background(), plaintext)
	require.NoError(t, err)
	assert.Equal(t, u.ID, who.ID)
}

func TestIssueKey_RefusesWhatItCannotAttachAKeyTo(t *testing.T) {
	m := newMem()
	_, _, err := uc(m).Register(context.Background(), "owner@example.com")
	require.NoError(t, err)
	before := len(m.keys)

	_, _, _, err = uc(m).IssueKey(context.Background(), "nobody@example.com", "recovery")
	assert.ErrorIs(t, err, ErrUserNotFound)
	_, _, _, err = uc(m).IssueKey(context.Background(), "not an address", "recovery")
	assert.ErrorIs(t, err, ErrInvalidEmail)
	_, _, _, err = uc(m).IssueKey(context.Background(), "owner@example.com", "  ")
	assert.ErrorIs(t, err, ErrInvalidKeyName)

	assert.Len(t, m.keys, before, "a refusal writes no key")
}
