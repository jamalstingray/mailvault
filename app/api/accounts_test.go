package api

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/mailvault/mailvault/domain/account"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestRegister_OpenReturns201WithKeyAndUser(t *testing.T) {
	ts := newTestServer(t, Config{})

	status, body := ts.do(t, http.MethodPost, "/v1/register", "", map[string]any{"email": "a@b.test"})

	require.Equal(t, http.StatusCreated, status)
	user, ok := body["user"].(map[string]any)
	require.True(t, ok, "user missing: %v", body)
	assert.Equal(t, "a@b.test", user["email"])
	assert.NotEmpty(t, user["id"])
	assert.NotEmpty(t, user["created_at"])

	key, ok := body["api_key"].(string)
	require.True(t, ok, "api_key missing: %v", body)
	assert.True(t, strings.HasPrefix(key, account.KeyPrefix), "key %q lacks the mv_ prefix", key)
}

func TestRegister_InvalidEmailIs400Validation(t *testing.T) {
	ts := newTestServer(t, Config{})
	ts.accounts.setRegisterErr(account.ErrInvalidEmail)

	status, body := ts.do(t, http.MethodPost, "/v1/register", "", map[string]any{"email": "nope"})

	assert.Equal(t, http.StatusBadRequest, status)
	assert.Equal(t, "validation", body["error"])
	assert.NotEmpty(t, body["message"])
}

func TestRegister_TakenEmailIs409Conflict(t *testing.T) {
	ts := newTestServer(t, Config{})
	ts.accounts.setRegisterErr(account.ErrEmailTaken)

	status, body := ts.do(t, http.MethodPost, "/v1/register", "", map[string]any{"email": "a@b.test"})

	assert.Equal(t, http.StatusConflict, status)
	assert.Equal(t, "conflict", body["error"])
}

func TestRegister_TokenGateRequiresHeader(t *testing.T) {
	ts := newTestServer(t, Config{RegistrationToken: "s3cret"})
	payload := map[string]any{"email": "a@b.test"}

	t.Run("missing", func(t *testing.T) {
		status, raw := ts.request(t, http.MethodPost, "/v1/register", nil, payload)
		var body map[string]any
		require.NoError(t, json.Unmarshal(raw, &body))
		assert.Equal(t, http.StatusForbidden, status)
		assert.Equal(t, "forbidden", body["error"])
	})

	t.Run("wrong", func(t *testing.T) {
		headers := map[string]string{"X-Registration-Token": "wrong"}
		status, raw := ts.request(t, http.MethodPost, "/v1/register", headers, payload)
		var body map[string]any
		require.NoError(t, json.Unmarshal(raw, &body))
		assert.Equal(t, http.StatusForbidden, status)
		assert.Equal(t, "forbidden", body["error"])
	})

	t.Run("correct", func(t *testing.T) {
		headers := map[string]string{"X-Registration-Token": "s3cret"}
		status, raw := ts.request(t, http.MethodPost, "/v1/register", headers, payload)
		assert.Equal(t, http.StatusCreated, status, "body: %s", raw)
	})
}

type unavailableAccounts struct{ Accounts }

func (unavailableAccounts) Authenticate(_ context.Context, key string) (account.User, account.APIKey, error) {
	return account.User{}, account.APIKey{}, fmt.Errorf("lookup failed for %s", key)
}

func TestAuth_LookupFailureReturnsInternalWithoutCredentials(t *testing.T) {
	var logs bytes.Buffer
	log := slog.New(slog.NewTextHandler(&logs, nil))
	router := NewRouter(Config{}, Services{Accounts: unavailableAccounts{}}, log)
	req := httptest.NewRequest(http.MethodGet, "/v1/me", nil)
	req.Header.Set("Authorization", "Bearer mv_private")
	w := httptest.NewRecorder()
	router.ServeHTTP(w, req)
	require.Equal(t, http.StatusInternalServerError, w.Code)
	assert.JSONEq(t, `{"error":"internal","message":"`+msgInternal+`"}`, w.Body.String())
	assert.Contains(t, logs.String(), "level=ERROR")
	assert.NotContains(t, logs.String(), "mv_private")
}

func TestAuth_MissingOrBadBearerIs401(t *testing.T) {
	ts := newTestServer(t, Config{})

	var bodies [][]byte
	for _, header := range []string{"", "Basic x", "Bearer nope", "Bearer", "Bearer  mv_x", "bearer nope"} {
		headers := map[string]string{}
		if header != "" {
			headers["Authorization"] = header
		}
		status, raw := ts.request(t, http.MethodGet, "/v1/me", headers, nil)
		assert.Equal(t, http.StatusUnauthorized, status, "header %q", header)

		var body map[string]any
		require.NoError(t, json.Unmarshal(raw, &body))
		assert.Equal(t, "unauthorized", body["error"], "header %q", header)
		bodies = append(bodies, raw)
	}

	// A revoked key must be indistinguishable from one that never existed.
	key := ts.registerUser(t, "a@b.test")
	keyID := ts.accounts.keyIDFor(key)
	status, _ := ts.do(t, http.MethodDelete, "/v1/keys/"+keyID+"?force=true", key, nil)
	require.Equal(t, http.StatusNoContent, status)

	_, revoked := ts.raw(t, http.MethodGet, "/v1/me", key, nil)
	for i, b := range bodies {
		assert.Equal(t, string(b), string(revoked), "401 body differs from case %d", i)
	}
}

func TestAuth_ValidKeyTouchesKeyAndSetsUser(t *testing.T) {
	ts := newTestServer(t, Config{})
	key := ts.registerUser(t, "a@b.test")
	keyID := ts.accounts.keyIDFor(key)
	require.NotEmpty(t, keyID)

	status, body := ts.do(t, http.MethodGet, "/v1/me", key, nil)

	require.Equal(t, http.StatusOK, status)
	user, ok := body["user"].(map[string]any)
	require.True(t, ok, "user missing: %v", body)
	assert.Equal(t, "a@b.test", user["email"])

	// TouchKey is asynchronous: it must never be on the request path.
	assert.Eventually(t, func() bool {
		for _, id := range ts.accounts.touchedKeys() {
			if id == keyID {
				return true
			}
		}
		return false
	}, time.Second, 10*time.Millisecond, "TouchKey was never called with %q", keyID)
}

func TestKeys_ListCreateRevoke(t *testing.T) {
	ts := newTestServer(t, Config{})
	key := ts.registerUser(t, "a@b.test")

	status, created := ts.do(t, http.MethodPost, "/v1/keys", key, map[string]any{"name": "ci"})
	require.Equal(t, http.StatusCreated, status)
	assert.Equal(t, "ci", created["name"])
	assert.Nil(t, created["last_used_at"])
	plaintext, ok := created["api_key"].(string)
	require.True(t, ok, "api_key missing: %v", created)
	assert.True(t, strings.HasPrefix(plaintext, account.KeyPrefix))
	newID, ok := created["id"].(string)
	require.True(t, ok)

	status, list := ts.doList(t, http.MethodGet, "/v1/keys", key, nil)
	require.Equal(t, http.StatusOK, status)
	names := map[string]bool{}
	for _, k := range list {
		names[k["name"].(string)] = true
		assert.NotContains(t, k, "api_key", "list must never carry key material")
	}
	assert.True(t, names["ci"], "created key missing from list: %v", list)
	assert.True(t, names["default"])

	status, _ = ts.do(t, http.MethodDelete, "/v1/keys/"+newID, key, nil)
	assert.Equal(t, http.StatusNoContent, status)

	status, body := ts.do(t, http.MethodDelete, "/v1/keys/does-not-exist", key, nil)
	assert.Equal(t, http.StatusNotFound, status)
	assert.Equal(t, "not_found", body["error"])
}

// An account whose last key is revoked cannot be signed in to again: there
// is no password, and its email is taken. So that revocation is refused with
// a code of its own, which a client can tell from any other conflict, and
// goes through only when the request says force. Force is what keeps a
// leaked key revocable at once even when it is the only one.
func TestKeys_TheLastKeyIsRevokedOnlyWithForce(t *testing.T) {
	ts := newTestServer(t, Config{})
	key := ts.registerUser(t, "a@b.test")
	id := ts.accounts.keyIDFor(key)

	for _, path := range []string{"/v1/keys/" + id, "/v1/keys/" + id + "?force=false"} {
		status, body := ts.do(t, http.MethodDelete, path, key, nil)
		require.Equal(t, http.StatusConflict, status, path)
		assert.Equal(t, "last_key", body["error"], path)
		assert.Contains(t, body["message"], "force=true", "the refusal says how to go ahead")
	}
	status, _ := ts.do(t, http.MethodGet, "/v1/me", key, nil)
	require.Equal(t, http.StatusOK, status, "a refused revocation leaves the key working")

	status, _ = ts.do(t, http.MethodDelete, "/v1/keys/"+id+"?force=true", key, nil)
	require.Equal(t, http.StatusNoContent, status)
	status, _ = ts.do(t, http.MethodGet, "/v1/me", key, nil)
	assert.Equal(t, http.StatusUnauthorized, status)
}

// A key that is not the last needs no force, and is not harmed by it.
func TestKeys_AKeyThatIsNotTheLastNeedsNoForce(t *testing.T) {
	ts := newTestServer(t, Config{})
	key := ts.registerUser(t, "a@b.test")

	for _, query := range []string{"", "?force=true"} {
		status, created := ts.do(t, http.MethodPost, "/v1/keys", key, map[string]any{"name": "ci"})
		require.Equal(t, http.StatusCreated, status)
		status, _ = ts.do(t, http.MethodDelete, "/v1/keys/"+created["id"].(string)+query, key, nil)
		assert.Equal(t, http.StatusNoContent, status, query)
	}
}

// force decides whether an account can be locked for good, so a value that
// is neither true nor false is refused instead of being read as one of them.
func TestKeys_ForceMustBeTrueOrFalse(t *testing.T) {
	ts := newTestServer(t, Config{})
	key := ts.registerUser(t, "a@b.test")
	id := ts.accounts.keyIDFor(key)

	for _, query := range []string{"?force=1", "?force=yes", "?force=TRUE", "?force=", "?force=true&force=false", "?force=%zz"} {
		status, body := ts.do(t, http.MethodDelete, "/v1/keys/"+id+query, key, nil)
		assert.Equal(t, http.StatusBadRequest, status, query)
		assert.Equal(t, "validation", body["error"], query)
	}
	status, _ := ts.do(t, http.MethodGet, "/v1/me", key, nil)
	assert.Equal(t, http.StatusOK, status, "nothing was revoked")
}
