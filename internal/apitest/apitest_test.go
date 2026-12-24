package apitest_test

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/mailvault/mailvault/app/api"
	"github.com/mailvault/mailvault/internal/agecrypt"
	"github.com/mailvault/mailvault/internal/apitest"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// post is a tiny request helper: this package's own tests only need to prove
// the fake behaves like the real API, not to be a client.
func do(t *testing.T, srv *httptest.Server, method, path, key, body string) (int, string) {
	t.Helper()
	var r io.Reader
	if body != "" {
		r = strings.NewReader(body)
	}
	req, err := http.NewRequest(method, srv.URL+path, r)
	require.NoError(t, err)
	if key != "" {
		req.Header.Set("Authorization", "Bearer "+key)
	}
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := srv.Client().Do(req)
	require.NoError(t, err)
	defer func() { _ = resp.Body.Close() }()
	b, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	return resp.StatusCode, string(b)
}

func TestServer_RegistersAndAuthenticates(t *testing.T) {
	srv, _ := apitest.New(api.Config{})
	defer srv.Close()

	status, body := do(t, srv, http.MethodPost, "/v1/register", "", `{"email":"a@example.com"}`)
	require.Equal(t, http.StatusCreated, status, body)

	var reg struct {
		User   struct{ ID, Email string }
		APIKey string `json:"api_key"`
	}
	require.NoError(t, json.Unmarshal([]byte(body), &reg))
	require.NotEmpty(t, reg.APIKey)
	assert.Equal(t, "a@example.com", reg.User.Email)

	status, body = do(t, srv, http.MethodGet, "/v1/me", reg.APIKey, "")
	assert.Equal(t, http.StatusOK, status, body)

	status, _ = do(t, srv, http.MethodGet, "/v1/me", "not-a-key", "")
	assert.Equal(t, http.StatusUnauthorized, status)

	status, _ = do(t, srv, http.MethodGet, "/v1/me", "", "")
	assert.Equal(t, http.StatusUnauthorized, status)
}

func TestServer_DuplicateEmailIsAConflict(t *testing.T) {
	srv, _ := apitest.New(api.Config{})
	defer srv.Close()

	_, _ = do(t, srv, http.MethodPost, "/v1/register", "", `{"email":"a@example.com"}`)
	status, body := do(t, srv, http.MethodPost, "/v1/register", "", `{"email":"a@example.com"}`)
	assert.Equal(t, http.StatusConflict, status)
	assert.Contains(t, body, `"error":"conflict"`)
}

func TestServer_DomainLifecycle(t *testing.T) {
	srv, store := apitest.New(api.Config{})
	defer srv.Close()

	_, body := do(t, srv, http.MethodPost, "/v1/register", "", `{"email":"a@example.com"}`)
	var reg struct {
		APIKey string `json:"api_key"`
	}
	require.NoError(t, json.Unmarshal([]byte(body), &reg))

	status, body := do(t, srv, http.MethodPost, "/v1/domains", reg.APIKey, `{"domain":"example.com"}`)
	require.Equal(t, http.StatusCreated, status, body)
	var d struct {
		ID, Domain, Status string
		DNS                struct {
			TXTName  string `json:"txt_name"`
			TXTValue string `json:"txt_value"`
		}
	}
	require.NoError(t, json.Unmarshal([]byte(body), &d))
	assert.Equal(t, "pending", d.Status)
	assert.Equal(t, "_mailvault.example.com", d.DNS.TXTName)
	assert.True(t, strings.HasPrefix(d.DNS.TXTValue, "mailvault-verify="))

	// The default store verifies successfully.
	status, body = do(t, srv, http.MethodPost, "/v1/domains/"+d.ID+"/verify", reg.APIKey, "")
	require.Equal(t, http.StatusOK, status, body)
	assert.Contains(t, body, `"status":"verified"`)

	// A store told to fail reproduces the 422 a missing TXT record produces.
	store.SetVerifyError(apitest.ErrVerificationFailed)
	status, body = do(t, srv, http.MethodPost, "/v1/domains/"+d.ID+"/verify", reg.APIKey, "")
	assert.Equal(t, http.StatusUnprocessableEntity, status)
	assert.Contains(t, body, `"error":"verification_failed"`)
}

func TestServer_UnknownIDIsNotFound(t *testing.T) {
	srv, _ := apitest.New(api.Config{})
	defer srv.Close()

	_, body := do(t, srv, http.MethodPost, "/v1/register", "", `{"email":"a@example.com"}`)
	var reg struct {
		APIKey string `json:"api_key"`
	}
	require.NoError(t, json.Unmarshal([]byte(body), &reg))

	status, _ := do(t, srv, http.MethodGet, "/v1/domains/22222222-2222-2222-2222-222222222222", reg.APIKey, "")
	assert.Equal(t, http.StatusNotFound, status)
}

func TestServer_RegistrationTokenIsEnforced(t *testing.T) {
	srv, _ := apitest.New(api.Config{RegistrationToken: "let-me-in"})
	defer srv.Close()

	status, _ := do(t, srv, http.MethodPost, "/v1/register", "", `{"email":"a@example.com"}`)
	assert.Equal(t, http.StatusForbidden, status, "the real registrationGate middleware must be in play")
}

// register returns the API key of a new account.
func register(t *testing.T, srv *httptest.Server, email string) string {
	t.Helper()
	status, body := do(t, srv, http.MethodPost, "/v1/register", "", `{"email":"`+email+`"}`)
	require.Equal(t, http.StatusCreated, status, body)
	var reg struct {
		APIKey string `json:"api_key"`
	}
	require.NoError(t, json.Unmarshal([]byte(body), &reg))
	return reg.APIKey
}

// createInbox creates an inbox over HTTP and returns its id.
func createInbox(t *testing.T, srv *httptest.Server, key, name string) string {
	t.Helper()
	status, body := do(t, srv, http.MethodPost, "/v1/inboxes", key,
		`{"name":"`+name+`","age_recipient":"`+testRecipient+`"}`)
	require.Equal(t, http.StatusCreated, status, body)
	var box struct{ ID string }
	require.NoError(t, json.Unmarshal([]byte(body), &box))
	return box.ID
}

const testRecipient = "age1ql3z7hjy54pw3hyww5ayyfg7zqgvc7w3j2elw8zmrj2kg5sfn9aqmcac8p"

type listing struct {
	Messages []struct {
		Seq       int64
		Recipient string
		Size      int
	}
	Cursor int64
}

func list(t *testing.T, srv *httptest.Server, key, inboxID, query string) listing {
	t.Helper()
	status, body := do(t, srv, http.MethodGet, "/v1/inboxes/"+inboxID+"/messages"+query, key, "")
	require.Equal(t, http.StatusOK, status, body)
	var l listing
	require.NoError(t, json.Unmarshal([]byte(body), &l))
	return l
}

func TestStore_ServesInboxesThroughTheRealRouter(t *testing.T) {
	srv, store := apitest.New(api.Config{})
	defer srv.Close()
	key := register(t, srv, "a@example.com")
	other := register(t, srv, "b@example.com")
	id := createInbox(t, srv, key, "main")

	first, err := agecrypt.Encrypt([]byte("one"), testRecipient)
	require.NoError(t, err)
	second, err := agecrypt.Encrypt([]byte("two"), testRecipient)
	require.NoError(t, err)

	require.Equal(t, int64(1), store.DepositInbox(t, id, "one@example.com", first))
	require.Equal(t, int64(2), store.DepositInbox(t, id, "two@example.com", second))
	assert.Equal(t, int64(1), store.DepositInbox(t, id, "one@example.com", first), "a retransmission is stored once")

	all := list(t, srv, key, id, "")
	require.Len(t, all.Messages, 2)
	assert.Equal(t, int64(2), all.Cursor)
	assert.Equal(t, len(first), all.Messages[0].Size)

	to := list(t, srv, key, id, "?to=TWO%40example.com")
	require.Len(t, to.Messages, 1)
	assert.Equal(t, "two@example.com", to.Messages[0].Recipient)

	since := list(t, srv, key, id, "?since=1")
	require.Len(t, since.Messages, 1)
	assert.Equal(t, int64(2), since.Messages[0].Seq)
	assert.Len(t, list(t, srv, key, id, "?limit=1").Messages, 1)

	status, body := do(t, srv, http.MethodGet, "/v1/inboxes/"+id+"/messages/1", key, "")
	require.Equal(t, http.StatusOK, status, body)
	var msg struct{ Ciphertext []byte }
	require.NoError(t, json.Unmarshal([]byte(body), &msg))
	assert.Equal(t, first, msg.Ciphertext)

	for _, req := range []struct{ method, path string }{
		{http.MethodGet, "/v1/inboxes/" + id},
		{http.MethodDelete, "/v1/inboxes/" + id},
		{http.MethodGet, "/v1/inboxes/" + id + "/messages"},
		{http.MethodGet, "/v1/inboxes/" + id + "/messages/1"},
		{http.MethodDelete, "/v1/inboxes/" + id + "/messages/1"},
	} {
		status, body := do(t, srv, req.method, req.path, other, "")
		assert.Equal(t, http.StatusNotFound, status, "%s %s: %s", req.method, req.path, body)
	}
	status, body = do(t, srv, http.MethodGet, "/v1/inboxes", other, "")
	require.Equal(t, http.StatusOK, status)
	assert.Equal(t, "[]\n", body)

	status, body = do(t, srv, http.MethodDelete, "/v1/inboxes/"+id+"/messages/1", key, "")
	require.Equal(t, http.StatusNoContent, status, body)
	status, _ = do(t, srv, http.MethodGet, "/v1/inboxes/"+id+"/messages/1", key, "")
	assert.Equal(t, http.StatusNotFound, status)

	status, body = do(t, srv, http.MethodGet, "/v1/inboxes/"+id, key, "")
	require.Equal(t, http.StatusOK, status)
	assert.Contains(t, body, `"last_seq":2,"messages":1,`)

	status, body = do(t, srv, http.MethodPost, "/v1/inboxes", key, `{"name":"main","age_recipient":"`+testRecipient+`"}`)
	assert.Equal(t, http.StatusConflict, status, body)
}

func TestStore_EnforcesInboxLimits(t *testing.T) {
	srv, _ := apitest.NewWith(api.Config{}, apitest.InboxConfig{
		MaxMessageBytes: 1 << 20, MaxMessages: 10, MaxBytes: 1 << 20, MaxPerUser: 1,
		Retention: time.Hour, MaxWait: time.Second, PollInterval: 10 * time.Millisecond, MaxWaitsPerUser: 1,
	})
	defer srv.Close()
	key := register(t, srv, "a@example.com")
	createInbox(t, srv, key, "main")

	status, body := do(t, srv, http.MethodPost, "/v1/inboxes", key, `{"name":"two","age_recipient":"`+testRecipient+`"}`)
	assert.Equal(t, http.StatusBadRequest, status, body)
}

func TestStore_AttachingAnotherUsersInboxIsNotFound(t *testing.T) {
	srv, _ := apitest.New(api.Config{})
	defer srv.Close()
	key := register(t, srv, "a@example.com")
	other := register(t, srv, "b@example.com")
	mine := createInbox(t, srv, key, "main")
	theirs := createInbox(t, srv, other, "main")

	status, body := do(t, srv, http.MethodPost, "/v1/domains", key, `{"domain":"example.com"}`)
	require.Equal(t, http.StatusCreated, status, body)
	var d struct{ ID string }
	require.NoError(t, json.Unmarshal([]byte(body), &d))
	add := func(localPart, inboxID string) (int, string) {
		return do(t, srv, http.MethodPost, "/v1/addresses", key,
			`{"domain_id":"`+d.ID+`","local_part":"`+localPart+`","inbox_id":"`+inboxID+`"}`)
	}

	status, body = add("x", theirs)
	assert.Equal(t, http.StatusNotFound, status, body)

	// An inbox alone is a sink.
	status, body = add("x", mine)
	require.Equal(t, http.StatusCreated, status, body)
	assert.Contains(t, body, `"inbox_id":"`+mine+`"`)
	var a struct{ ID string }
	require.NoError(t, json.Unmarshal([]byte(body), &a))

	put := func(body string) (int, string) {
		return do(t, srv, http.MethodPut, "/v1/addresses/"+a.ID, key, body)
	}
	status, body = put(`{"inbox_id":"` + theirs + `","enabled":true}`)
	assert.Equal(t, http.StatusNotFound, status, body)
	status, body = put(`{"inbox_id":"` + mine + `","enabled":false}`)
	assert.Equal(t, http.StatusOK, status, body)
	status, body = put(`{"enabled":true}`)
	assert.Equal(t, http.StatusBadRequest, status, "no sink left: %s", body)

	// Deleting the inbox detaches it, as the schema's ON DELETE SET NULL does.
	status, body = do(t, srv, http.MethodDelete, "/v1/inboxes/"+mine, key, "")
	require.Equal(t, http.StatusNoContent, status, body)
	status, body = do(t, srv, http.MethodGet, "/v1/addresses/"+a.ID, key, "")
	require.Equal(t, http.StatusOK, status, body)
	assert.Contains(t, body, `"inbox_id":null`)
}
