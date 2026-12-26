package mailvault

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// captured is what recordingServer saw on its single request.
type captured struct {
	method      string
	path        string
	escapedPath string
	// escapedPath is the path as it travelled on the wire. It is the only
	// field in which percent-encoding survives: net/url decodes %2F back
	// into a literal "/" when the server parses the request, so path is
	// identical whether or not an id was escaped, and an escaping bug is
	// invisible in it.
	query  string
	body   string
	header http.Header
}

// recordingServer replies with status and body, recording the request it was
// given so a test can assert the wire call as well as the decoded result.
func recordingServer(t *testing.T, status int, body string) (*httptest.Server, *captured) {
	t.Helper()
	got := &captured{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, err := io.ReadAll(r.Body)
		require.NoError(t, err)
		got.method, got.path, got.escapedPath = r.Method, r.URL.Path, r.URL.EscapedPath()
		got.query, got.body, got.header = r.URL.RawQuery, string(b), r.Header.Clone()
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		if body != "" {
			_, _ = w.Write([]byte(body))
		}
	}))
	t.Cleanup(srv.Close)
	return srv, got
}

func TestRegister(t *testing.T) {
	srv, got := recordingServer(t, http.StatusCreated, `{
		"user":{"id":"11111111-1111-1111-1111-111111111111","email":"a@example.com","created_at":"2026-09-07T10:00:00Z"},
		"api_key":"mv_plaintext"
	}`)
	c, err := New(srv.URL, WithHTTPClient(srv.Client()))
	require.NoError(t, err)

	user, key, err := c.Register(context.Background(), "a@example.com", "")
	require.NoError(t, err)

	assert.Equal(t, http.MethodPost, got.method)
	assert.Equal(t, "/v1/register", got.path)
	assert.JSONEq(t, `{"email":"a@example.com"}`, got.body)
	assert.Empty(t, got.header.Values("X-Registration-Token"), "an empty token must omit the header entirely")
	assert.Equal(t, "a@example.com", user.Email)
	assert.Equal(t, "11111111-1111-1111-1111-111111111111", user.ID)
	assert.Equal(t, time.Date(2026, 9, 7, 10, 0, 0, 0, time.UTC), user.CreatedAt.UTC())
	assert.Equal(t, "mv_plaintext", key)
}

func TestRegister_SendsTheRegistrationToken(t *testing.T) {
	srv, got := recordingServer(t, http.StatusCreated, `{"user":{},"api_key":"k"}`)
	c, err := New(srv.URL, WithHTTPClient(srv.Client()))
	require.NoError(t, err)

	_, _, err = c.Register(context.Background(), "a@example.com", "secret-token")
	require.NoError(t, err)
	assert.Equal(t, "secret-token", got.header.Get("X-Registration-Token"))
}

func TestRegister_NeedsNoAPIKey(t *testing.T) {
	srv, _ := recordingServer(t, http.StatusCreated, `{"user":{},"api_key":"k"}`)
	c, err := New(srv.URL, WithHTTPClient(srv.Client()))
	require.NoError(t, err)

	_, _, err = c.Register(context.Background(), "a@example.com", "")
	assert.NoError(t, err, "registration is the route reached before a key exists")
}

func TestMe(t *testing.T) {
	srv, got := recordingServer(t, http.StatusOK,
		`{"user":{"id":"u1","email":"a@example.com","created_at":"2026-09-07T10:00:00Z"}}`)
	c, err := New(srv.URL, WithAPIKey("k"), WithHTTPClient(srv.Client()))
	require.NoError(t, err)

	user, err := c.Me(context.Background())
	require.NoError(t, err)
	assert.Equal(t, http.MethodGet, got.method)
	assert.Equal(t, "/v1/me", got.path)
	assert.Equal(t, "a@example.com", user.Email)
}

func TestListKeys(t *testing.T) {
	srv, got := recordingServer(t, http.StatusOK, `[
		{"id":"k1","name":"laptop","created_at":"2026-09-07T10:00:00Z","last_used_at":"2026-09-07T12:00:00Z"},
		{"id":"k2","name":"ci","created_at":"2026-09-07T11:00:00Z","last_used_at":null}
	]`)
	c, err := New(srv.URL, WithAPIKey("k"), WithHTTPClient(srv.Client()))
	require.NoError(t, err)

	keys, err := c.ListKeys(context.Background())
	require.NoError(t, err)
	assert.Equal(t, http.MethodGet, got.method)
	assert.Equal(t, "/v1/keys", got.path)
	require.Len(t, keys, 2)
	assert.Equal(t, "laptop", keys[0].Name)
	require.NotNil(t, keys[0].LastUsedAt)
	assert.Equal(t, time.Date(2026, 9, 7, 12, 0, 0, 0, time.UTC), keys[0].LastUsedAt.UTC())
	assert.Nil(t, keys[1].LastUsedAt, "a key that has never been used must decode as nil, not the zero time")
	assert.Empty(t, keys[0].Key, "a listing never carries plaintext")
}

func TestCreateKey(t *testing.T) {
	srv, got := recordingServer(t, http.StatusCreated,
		`{"id":"k1","name":"ci","created_at":"2026-09-07T10:00:00Z","last_used_at":null,"api_key":"mv_plaintext"}`)
	c, err := New(srv.URL, WithAPIKey("k"), WithHTTPClient(srv.Client()))
	require.NoError(t, err)

	key, err := c.CreateKey(context.Background(), "ci")
	require.NoError(t, err)
	assert.Equal(t, http.MethodPost, got.method)
	assert.Equal(t, "/v1/keys", got.path)
	assert.JSONEq(t, `{"name":"ci"}`, got.body)
	assert.Equal(t, "ci", key.Name)
	assert.Equal(t, "mv_plaintext", key.Key, "creation is one of the two moments plaintext exists")
}

func TestRevokeKey(t *testing.T) {
	srv, got := recordingServer(t, http.StatusNoContent, "")
	c, err := New(srv.URL, WithAPIKey("k"), WithHTTPClient(srv.Client()))
	require.NoError(t, err)

	require.NoError(t, c.RevokeKey(context.Background(), "k1"))
	assert.Equal(t, http.MethodDelete, got.method)
	assert.Equal(t, "/v1/keys/k1", got.path)
}

// TestRevokeKey_EscapesTheID proves a caller-supplied id cannot climb out of
// its path segment and address a different route.
//
// It asserts on the escaped path rather than r.URL.Path. Go decodes %2F back
// into a literal "/" while parsing the request, so r.URL.Path reads
// "/v1/keys/../domains/d1" whether the id was escaped or not — an assertion on
// it would pass with the escaping removed, which is exactly the regression
// this test exists to catch.
func TestRevokeKey_EscapesTheID(t *testing.T) {
	srv, got := recordingServer(t, http.StatusNoContent, "")
	c, err := New(srv.URL, WithAPIKey("k"), WithHTTPClient(srv.Client()))
	require.NoError(t, err)

	require.NoError(t, c.RevokeKey(context.Background(), "../domains/d1"))
	assert.Equal(t, "/v1/keys/..%2Fdomains%2Fd1", got.escapedPath,
		"the id must travel as one percent-encoded segment, not as a traversal")
	assert.NotContains(t, got.escapedPath, "/../",
		"no literal traversal segment may reach the server")
}

func TestAccountMethods_PropagateAPIErrors(t *testing.T) {
	srv, _ := recordingServer(t, http.StatusConflict, `{"error":"conflict","message":"email is already registered"}`)
	c, err := New(srv.URL, WithAPIKey("k"), WithHTTPClient(srv.Client()))
	require.NoError(t, err)

	_, _, err = c.Register(context.Background(), "a@example.com", "")
	var apiErr *Error
	require.ErrorAs(t, err, &apiErr)
	assert.Equal(t, CodeConflict, apiErr.Code)
	assert.Equal(t, "email is already registered", apiErr.Message)
}

func TestAuthenticatedMethodsRequireAKey(t *testing.T) {
	c, err := New("https://example.com")
	require.NoError(t, err)
	ctx := context.Background()

	_, err = c.Me(ctx)
	assert.ErrorIs(t, err, ErrNoAPIKey)
	_, err = c.ListKeys(ctx)
	assert.ErrorIs(t, err, ErrNoAPIKey)
	_, err = c.CreateKey(ctx, "x")
	assert.ErrorIs(t, err, ErrNoAPIKey)
	assert.ErrorIs(t, c.RevokeKey(ctx, "k1"), ErrNoAPIKey)
	assert.ErrorIs(t, c.ForceRevokeKey(ctx, "k1"), ErrNoAPIKey)
}

// The API refuses to revoke an account's last key, with a code of its own.
// RevokeKey hands that refusal to the caller untouched, so a program that
// revokes keys cannot lock its account by accident.
func TestRevokeKey_TheLastKeyIsRefusedWithItsOwnCode(t *testing.T) {
	srv, got := recordingServer(t, http.StatusConflict, `{"error":"last_key","message":"this is the account's last API key"}`)
	c, err := New(srv.URL, WithAPIKey("k"), WithHTTPClient(srv.Client()))
	require.NoError(t, err)

	err = c.RevokeKey(context.Background(), "k1")
	var apiErr *Error
	require.ErrorAs(t, err, &apiErr)
	assert.Equal(t, CodeLastKey, apiErr.Code)
	assert.Empty(t, got.query, "RevokeKey never forces")
}

// ForceRevokeKey is the same request with force, and says so in its name:
// taking an account's last key is a decision, not an option left set.
func TestForceRevokeKey(t *testing.T) {
	srv, got := recordingServer(t, http.StatusNoContent, "")
	c, err := New(srv.URL, WithAPIKey("k"), WithHTTPClient(srv.Client()))
	require.NoError(t, err)

	require.NoError(t, c.ForceRevokeKey(context.Background(), "../domains/d1"))
	assert.Equal(t, http.MethodDelete, got.method)
	assert.Equal(t, "/v1/keys/..%2Fdomains%2Fd1", got.escapedPath)
	assert.Equal(t, "force=true", got.query)
}
