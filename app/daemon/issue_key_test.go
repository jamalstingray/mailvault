package daemon

import (
	"bytes"
	"context"
	"io"
	"log/slog"
	"strings"
	"testing"

	"github.com/mailvault/mailvault/domain/account"
	"github.com/mailvault/mailvault/gateways/repository/pg"
	"github.com/mailvault/mailvault/internal/testpg"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// lockedOutAccount registers email and revokes its only key, which is the
// state `mailvaultd issue-key` exists for. It returns the use case to check
// the outcome through, and the account.
func lockedOutAccount(t *testing.T, email string) (accounts *account.UseCase, user account.User, dsn string) {
	t.Helper()
	pool, dsn := testpg.Start(t)
	accounts = account.New(pg.NewAccountRepository(pool), slog.New(slog.NewTextHandler(io.Discard, nil)))

	ctx := context.Background()
	user, key, err := accounts.Register(ctx, email)
	require.NoError(t, err)
	_, k, err := accounts.Authenticate(ctx, key)
	require.NoError(t, err)
	require.NoError(t, accounts.RevokeKey(ctx, user.ID, k.ID, true))
	return accounts, user, dsn
}

// The whole of the recovery: the operator names the account by its email,
// and what comes back on stdout, alone, is a key that signs in to it.
// Everything said about the key goes to stderr, so the output can be piped
// to wherever the key is going without the key landing in a log.
func TestIssueKey_PrintsAKeyThatSignsInToTheAccount(t *testing.T) {
	if testing.Short() {
		t.Skip("requires docker")
	}
	accounts, user, dsn := lockedOutAccount(t, "owner@example.com")

	var stdout, stderr bytes.Buffer
	err := IssueKey(context.Background(), Config{DatabaseURL: dsn}, []string{" Owner@Example.COM "}, &stdout, &stderr)
	require.NoError(t, err, stderr.String())

	key := strings.TrimSuffix(stdout.String(), "\n")
	require.True(t, strings.HasPrefix(key, account.KeyPrefix), "stdout carries the key and nothing else: %q", stdout.String())
	require.NotContains(t, key, "\n")

	who, issued, err := accounts.Authenticate(context.Background(), key)
	require.NoError(t, err)
	assert.Equal(t, user.ID, who.ID)
	assert.Equal(t, "recovery", issued.Name, "the name tells the holder where the key came from")

	assert.Contains(t, stderr.String(), "owner@example.com")
	assert.Contains(t, stderr.String(), issued.ID)
	assert.Contains(t, stderr.String(), "shown once")
	assert.NotContains(t, stderr.String(), key, "the key itself is never written beside the notes")
}

func TestIssueKey_NamesTheKeyAsTheOperatorAsks(t *testing.T) {
	if testing.Short() {
		t.Skip("requires docker")
	}
	accounts, _, dsn := lockedOutAccount(t, "owner@example.com")

	var stdout bytes.Buffer
	err := IssueKey(context.Background(), Config{DatabaseURL: dsn}, []string{"owner@example.com", "reissued for the laptop"}, &stdout, io.Discard)
	require.NoError(t, err)

	_, issued, err := accounts.Authenticate(context.Background(), strings.TrimSpace(stdout.String()))
	require.NoError(t, err)
	assert.Equal(t, "reissued for the laptop", issued.Name)
}

// A refusal prints no key and writes none, and says what was wrong in terms
// of what the operator typed.
func TestIssueKey_RefusesWithoutIssuingAKey(t *testing.T) {
	if testing.Short() {
		t.Skip("requires docker")
	}
	accounts, user, dsn := lockedOutAccount(t, "owner@example.com")

	for name, tc := range map[string]struct {
		args []string
		want string
	}{
		"no email":            {nil, "usage: mailvaultd issue-key <email> [key-name]"},
		"too many arguments":  {[]string{"owner@example.com", "a", "b"}, "usage: mailvaultd issue-key <email> [key-name]"},
		"nobody's email":      {[]string{"nobody@example.com"}, `no account is registered as "nobody@example.com"`},
		"not an email":        {[]string{"owner"}, `"owner" is not an email address`},
		"a name not storable": {[]string{"owner@example.com", strings.Repeat("n", 101)}, "key name"},
	} {
		t.Run(name, func(t *testing.T) {
			var stdout bytes.Buffer
			err := IssueKey(context.Background(), Config{DatabaseURL: dsn}, tc.args, &stdout, io.Discard)
			require.ErrorContains(t, err, tc.want)
			assert.Empty(t, stdout.String())
		})
	}

	keys, err := accounts.ListKeys(context.Background(), user.ID, account.KeyQuery{Limit: 100})
	require.NoError(t, err)
	assert.Empty(t, keys)
}

// The smtp role is the half of a split deployment that holds no database, on
// purpose. The command says so instead of dialling whatever DATABASE_URL
// happens to be in its environment.
func TestIssueKey_RunsOnlyWhereTheDatabaseIs(t *testing.T) {
	var stdout bytes.Buffer
	cfg := Config{Role: roleSMTP, DatabaseURL: "postgres://nobody@127.0.0.1:1/none"}
	err := IssueKey(context.Background(), cfg, []string{"owner@example.com"}, &stdout, io.Discard)
	require.ErrorContains(t, err, "ROLE=smtp")
	assert.Empty(t, stdout.String())
}

// failingWriter is an output that takes nothing: a closed pipe, or a
// redirect to a disk that is full.
type failingWriter struct{}

func (failingWriter) Write([]byte) (int, error) { return 0, io.ErrClosedPipe }

// The key is in the database before it is written out. If the write fails
// the command must not report success: the operator would hand on a key
// nobody has. It says which key that was, so it can be revoked, and it does
// not put the key on stderr instead.
func TestIssueKey_AKeyThatCouldNotBeWrittenIsAFailure(t *testing.T) {
	if testing.Short() {
		t.Skip("requires docker")
	}
	accounts, user, dsn := lockedOutAccount(t, "owner@example.com")

	var stderr bytes.Buffer
	err := IssueKey(context.Background(), Config{DatabaseURL: dsn}, []string{"owner@example.com"}, failingWriter{}, &stderr)

	require.ErrorIs(t, err, io.ErrClosedPipe)
	keys, listErr := accounts.ListKeys(context.Background(), user.ID, account.KeyQuery{Limit: 100})
	require.NoError(t, listErr)
	require.Len(t, keys, 1, "the key was issued before the write failed")
	assert.Contains(t, err.Error(), keys[0].ID, "the operator is told which key to have revoked")
	assert.Contains(t, err.Error(), "mailvault keys revoke")
	assert.NotContains(t, err.Error()+stderr.String(), account.KeyPrefix, "the key is not written anywhere else")
}
