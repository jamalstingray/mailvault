package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"github.com/mailvault/mailvault/domain/endpoint"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// --- endpoints ---------------------------------------------------------------

// TestEndpoints_Lifecycle exercises create, list, verify, delete and the
// 404-after-delete, and pins the one property that matters most here:
// verify_token must never appear on the wire, at any level, for any request.
func TestEndpoints_Lifecycle(t *testing.T) {
	ts := newTestServer(t, Config{})
	key := ts.registerUser(t, "endpoints@example.test")

	status, raw := ts.raw(t, http.MethodPost, "/v1/endpoints", key, map[string]any{
		"name":          "prod",
		"url":           "https://hooks.example.test/mail",
		"age_recipient": testEndpointRecipient,
		"encrypt":       true,
		"format":        "json",
	})
	require.Equal(t, http.StatusCreated, status, "body: %s", raw)

	var created map[string]any
	require.NoError(t, json.Unmarshal(raw, &created))
	assert.Equal(t, "prod", created["name"])
	// The fake Challenger always succeeds, so a freshly created endpoint
	// verifies immediately.
	assert.Equal(t, endpoint.StateVerified, created["state"])

	// The verification token is never exposed, on any endpoint of the API.
	assert.NotContains(t, string(raw), "verify_token")

	id, _ := created["id"].(string)
	require.NotEmpty(t, id, "id missing: %v", created)

	status, list := ts.doList(t, http.MethodGet, "/v1/endpoints", key, nil)
	require.Equal(t, http.StatusOK, status)
	found := false
	for _, e := range list {
		if e["name"] == "prod" {
			found = true
		}
	}
	assert.True(t, found, "created endpoint missing from list: %v", list)

	status, _ = ts.do(t, http.MethodPost, "/v1/endpoints/"+id+"/verify", key, nil)
	assert.Equal(t, http.StatusOK, status)

	status, _ = ts.do(t, http.MethodDelete, "/v1/endpoints/"+id, key, nil)
	assert.Equal(t, http.StatusNoContent, status)

	status, body := ts.do(t, http.MethodGet, "/v1/endpoints/"+id, key, nil)
	assert.Equal(t, http.StatusNotFound, status)
	assert.Equal(t, "not_found", body["error"])
}

// TestEndpoints_RejectBadInput drives every validation sentinel
// domain/endpoint's normalize can return through the real use case wired by
// newEndpoints, proving the handler's decoding and error mapping actually
// reach it rather than a fake that would accept anything.
func TestEndpoints_RejectBadInput(t *testing.T) {
	ts := newTestServer(t, Config{})
	key := ts.registerUser(t, "bad@example.test")

	for name, payload := range map[string]string{
		"no name":          `{"url":"https://h.test/m","encrypt":false}`,
		"encrypt left out": `{"name":"p","url":"https://h.test/m"}`,
		"key not to use":   `{"name":"p","url":"https://h.test/m","encrypt":false,"age_recipient":"` + testEndpointRecipient + `"}`,
		"bad format":       `{"name":"p","url":"https://h.test/m","encrypt":false,"format":"xml"}`,
		"encrypt, no key":  `{"name":"p","url":"https://h.test/m","encrypt":true}`,
		"bad age key":      `{"name":"p","url":"https://h.test/m","encrypt":true,"age_recipient":"nope"}`,
		"name with spaces": `{"name":"my endpoint","url":"https://h.test/m","encrypt":false}`,
	} {
		t.Run(name, func(t *testing.T) {
			status, body := ts.do(t, http.MethodPost, "/v1/endpoints", key, payload)
			assert.Equal(t, http.StatusBadRequest, status, "body: %v", body)
			assert.Equal(t, "validation", body["error"])
		})
	}
}

// TestEndpoints_EncryptionIsAlwaysAnExplicitChoice runs create and update
// through every way of saying, or not saying, whether the payload is
// encrypted. Two outcomes are allowed: the request does what it says, or it
// is refused and nothing changes. Unencrypted delivery is never picked for a
// caller, by a missing field or by dropping the key it sent.
func TestEndpoints_EncryptionIsAlwaysAnExplicitChoice(t *testing.T) {
	cases := []struct {
		name    string
		encrypt any // nil leaves the field out
		key     string
		ok      bool
	}{
		{"encrypt absent, key sent", nil, testEndpointRecipient, false},
		{"encrypt absent, no key", nil, "", false},
		{"encrypt true, key sent", true, testEndpointRecipient, true},
		{"encrypt true, no key", true, "", false},
		{"encrypt false, key sent", false, testEndpointRecipient, false},
		{"encrypt false, no key", false, "", true},
	}
	body := func(encrypt any, key string) map[string]any {
		b := map[string]any{"name": "prod", "url": "https://hooks.example.test/mail", "format": "json"}
		if encrypt != nil {
			b["encrypt"] = encrypt
		}
		if key != "" {
			b["age_recipient"] = key
		}
		return b
	}

	for _, tc := range cases {
		t.Run("create/"+tc.name, func(t *testing.T) {
			ts := newTestServer(t, Config{})
			key := ts.registerUser(t, "matrix@example.test")

			status, got := ts.do(t, http.MethodPost, "/v1/endpoints", key, body(tc.encrypt, tc.key))
			if !tc.ok {
				assert.Equal(t, http.StatusBadRequest, status, "body: %v", got)
				assert.Equal(t, "validation", got["error"])
				_, list := ts.doList(t, http.MethodGet, "/v1/endpoints", key, nil)
				assert.Empty(t, list, "a refused create must store nothing")
				return
			}
			require.Equal(t, http.StatusCreated, status, "body: %v", got)
			assert.Equal(t, tc.encrypt, got["encrypt"])
			assert.Equal(t, tc.key, got["age_recipient"])
		})

		t.Run("update/"+tc.name, func(t *testing.T) {
			ts := newTestServer(t, Config{})
			key := ts.registerUser(t, "matrix@example.test")
			status, created := ts.do(t, http.MethodPost, "/v1/endpoints", key, body(true, testEndpointRecipient))
			require.Equal(t, http.StatusCreated, status, "body: %v", created)
			id, _ := created["id"].(string)

			status, got := ts.do(t, http.MethodPatch, "/v1/endpoints/"+id, key, body(tc.encrypt, tc.key))
			if tc.ok {
				require.Equal(t, http.StatusOK, status, "body: %v", got)
				assert.Equal(t, tc.encrypt, got["encrypt"])
				assert.Equal(t, tc.key, got["age_recipient"])
				return
			}
			assert.Equal(t, http.StatusBadRequest, status, "body: %v", got)
			assert.Equal(t, "validation", got["error"])

			// Refused before anything was written: still encrypting, to
			// the key it had.
			status, after := ts.do(t, http.MethodGet, "/v1/endpoints/"+id, key, nil)
			require.Equal(t, http.StatusOK, status)
			assert.Equal(t, true, after["encrypt"])
			assert.Equal(t, testEndpointRecipient, after["age_recipient"])
		})
	}
}

// TestEndpoints_AreScopedToTheirOwner proves one account's endpoint is
// invisible to another's key, the same as every other resource in this API.
func TestEndpoints_AreScopedToTheirOwner(t *testing.T) {
	ts := newTestServer(t, Config{})
	mine := ts.registerUser(t, "mine@example.test")
	theirs := ts.registerUser(t, "theirs@example.test")

	status, created := ts.do(t, http.MethodPost, "/v1/endpoints", mine, map[string]any{
		"name": "prod", "url": "https://h.test/m", "encrypt": false,
	})
	require.Equal(t, http.StatusCreated, status)
	id, _ := created["id"].(string)
	require.NotEmpty(t, id)

	status, _ = ts.do(t, http.MethodGet, "/v1/endpoints/"+id, theirs, nil)
	assert.Equal(t, http.StatusNotFound, status)
}

// TestEndpoints_VerifyFailureReturnsTheChallengeTextButNeverLogsIt pins both
// halves of one requirement: Verify's failure text — which can
// legitimately embed the endpoint's own URL — must reach the operator who
// asked, and must never reach the server log.
func TestEndpoints_VerifyFailureReturnsTheChallengeTextButNeverLogsIt(t *testing.T) {
	var buf bytes.Buffer
	log := slog.New(slog.NewTextHandler(&buf, nil))

	accounts := newFakeAccounts()
	routes := newFakeRouting()
	repo := newFakeEndpointRepo()
	challenger := &failingChallenger{err: errors.New("dial tcp 10.0.0.9:443: connect: connection refused")}
	endpoints := endpoint.New(repo, challenger, fakeEndpointURLChecker{}, parseAgeRecipient, log)

	srv := httptest.NewServer(NewRouter(Config{}, Services{Accounts: accounts, Routing: routes, Endpoints: endpoints}, log))
	defer srv.Close()
	ts := &testServer{Server: srv, accounts: accounts, routing: routes}

	key := ts.registerUser(t, "verify@example.test")
	status, created := ts.do(t, http.MethodPost, "/v1/endpoints", key, map[string]any{
		"name": "prod", "url": "https://10.0.0.9/hook", "encrypt": false,
	})
	require.Equal(t, http.StatusCreated, status)
	assert.Equal(t, endpoint.StatePending, created["state"], "the challenger fails, so Add must leave it pending")
	id, _ := created["id"].(string)
	require.NotEmpty(t, id)

	buf.Reset()
	status, body := ts.do(t, http.MethodPost, "/v1/endpoints/"+id+"/verify", key, nil)
	require.Equal(t, http.StatusUnprocessableEntity, status)
	assert.Equal(t, "endpoint_not_verified", body["error"])
	msg, _ := body["message"].(string)
	assert.Contains(t, msg, "connection refused", "the operator asking to verify their own endpoint must see why it failed")

	assert.NotContains(t, buf.String(), "connection refused", "the challenge failure text must never reach a server log")
	assert.NotContains(t, buf.String(), "10.0.0.9", "the endpoint's own URL/IP must never reach a server log")
}

// failingChallenger always fails with err, for
// TestEndpoints_VerifyFailureReturnsTheChallengeTextButNeverLogsIt.
type failingChallenger struct{ err error }

func (f *failingChallenger) Challenge(context.Context, string, string, string) error { return f.err }

// TestEndpoints_UpdateBasedOnAStaleVersionIsAConflict is the lost update a
// read-modify-write client would otherwise cause: PATCH replaces the whole
// configuration, so a client that read the endpoint, changed one field and
// sent everything back undoes any edit made in between. Sending the version
// it read turns that into a 409 that writes nothing.
func TestEndpoints_UpdateBasedOnAStaleVersionIsAConflict(t *testing.T) {
	ts := newTestServer(t, Config{})
	key := ts.registerUser(t, "versions@example.test")

	status, created := ts.do(t, http.MethodPost, "/v1/endpoints", key, map[string]any{
		"name": "prod", "url": "https://a.example.test/hook", "encrypt": false, "format": "json",
	})
	require.Equal(t, http.StatusCreated, status)
	assert.EqualValues(t, 1, created["version"])
	id, _ := created["id"].(string)
	require.NotEmpty(t, id)

	// Two clients read version 1. The first changes the format.
	status, updated := ts.do(t, http.MethodPatch, "/v1/endpoints/"+id, key, map[string]any{
		"url": "https://a.example.test/hook", "encrypt": false, "format": "raw", "version": 1,
	})
	require.Equal(t, http.StatusOK, status)
	assert.EqualValues(t, 2, updated["version"])

	// The second changes the URL, and sends back the format it read.
	status, body := ts.do(t, http.MethodPatch, "/v1/endpoints/"+id, key, map[string]any{
		"url": "https://b.example.test/hook", "encrypt": false, "format": "json", "version": 1,
	})
	assert.Equal(t, http.StatusConflict, status)
	assert.Equal(t, "conflict", body["error"])

	status, got := ts.do(t, http.MethodGet, "/v1/endpoints/"+id, key, nil)
	require.Equal(t, http.StatusOK, status)
	assert.Equal(t, "https://a.example.test/hook", got["url"])
	assert.Equal(t, "raw", got["format"], "the first client's edit must survive")
	assert.EqualValues(t, 2, got["version"])
}

func TestEndpoints_UpdateWithoutAVersionStillReplacesTheConfiguration(t *testing.T) {
	ts := newTestServer(t, Config{})
	key := ts.registerUser(t, "unversioned@example.test")
	status, created := ts.do(t, http.MethodPost, "/v1/endpoints", key, map[string]any{
		"name": "prod", "url": "https://a.example.test/hook", "encrypt": false,
	})
	require.Equal(t, http.StatusCreated, status)
	id, _ := created["id"].(string)

	for want := 2; want <= 3; want++ {
		status, updated := ts.do(t, http.MethodPatch, "/v1/endpoints/"+id, key, map[string]any{
			"url": "https://a.example.test/hook", "encrypt": false, "format": "raw",
		})
		require.Equal(t, http.StatusOK, status)
		assert.EqualValues(t, want, updated["version"], "every edit advances the version, conditional or not")
	}
}

func TestEndpoints_UpdateRejectsANegativeVersion(t *testing.T) {
	ts := newTestServer(t, Config{})
	key := ts.registerUser(t, "negative@example.test")
	status, created := ts.do(t, http.MethodPost, "/v1/endpoints", key, map[string]any{
		"name": "prod", "url": "https://a.example.test/hook", "encrypt": false,
	})
	require.Equal(t, http.StatusCreated, status)
	id, _ := created["id"].(string)

	// Not a conflict: no endpoint was ever at version -1, and telling the
	// client to read again would send it round in circles.
	status, body := ts.do(t, http.MethodPatch, "/v1/endpoints/"+id, key, map[string]any{
		"url": "https://a.example.test/hook", "encrypt": false, "version": -1,
	})
	assert.Equal(t, http.StatusBadRequest, status)
	assert.Equal(t, "validation", body["error"])
}

// TestEndpoints_VerifyOvertakenByAnEditIsAConflict pins what a client sees
// when the endpoint is repointed while its handshake is in flight: the old
// URL's answer approves nothing, the request says so with a 409 rather than
// a 200 or a 500, and the endpoint is left pending at its new URL.
func TestEndpoints_VerifyOvertakenByAnEditIsAConflict(t *testing.T) {
	const oldURL, newURL = "https://old.example.test/hook", "https://new.example.test/hook"

	accounts := newFakeAccounts()
	routes := newFakeRouting()
	challenger := &scriptedChallenger{refuse: map[string]bool{oldURL: true, newURL: true}}
	endpoints := endpoint.New(newFakeEndpointRepo(), challenger, fakeEndpointURLChecker{}, parseAgeRecipient, testLogger())

	srv := httptest.NewServer(NewRouter(Config{}, Services{Accounts: accounts, Routing: routes, Endpoints: endpoints}, testLogger()))
	defer srv.Close()
	ts := &testServer{Server: srv, accounts: accounts, routing: routes}

	key := ts.registerUser(t, "overtaken@example.test")
	status, created := ts.do(t, http.MethodPost, "/v1/endpoints", key, map[string]any{
		"name": "prod", "url": oldURL, "encrypt": false,
	})
	require.Equal(t, http.StatusCreated, status)
	require.Equal(t, endpoint.StatePending, created["state"])
	id, _ := created["id"].(string)
	require.NotEmpty(t, id)

	// From here the old URL answers its challenge, but only after a second
	// request has moved the endpoint to the new URL, which never answers.
	challenger.answer(oldURL, func() {
		status, _ := ts.do(t, http.MethodPatch, "/v1/endpoints/"+id, key, map[string]any{
			"url": newURL, "encrypt": false,
		})
		assert.Equal(t, http.StatusOK, status)
	})

	status, body := ts.do(t, http.MethodPost, "/v1/endpoints/"+id+"/verify", key, nil)
	assert.Equal(t, http.StatusConflict, status)
	assert.Equal(t, "conflict", body["error"])

	status, got := ts.do(t, http.MethodGet, "/v1/endpoints/"+id, key, nil)
	require.Equal(t, http.StatusOK, status)
	assert.Equal(t, newURL, got["url"])
	assert.Equal(t, endpoint.StatePending, got["state"])
	assert.Nil(t, got["verified_at"])
}

// scriptedChallenger refuses the URLs it was told to refuse and accepts the
// rest, optionally running a step in the middle of one URL's handshake.
type scriptedChallenger struct {
	mu     sync.Mutex
	refuse map[string]bool
	during map[string]func()
}

// answer makes url accept its next challenge, after running during.
func (c *scriptedChallenger) answer(url string, during func()) {
	c.mu.Lock()
	defer c.mu.Unlock()
	delete(c.refuse, url)
	if c.during == nil {
		c.during = map[string]func(){}
	}
	c.during[url] = during
}

func (c *scriptedChallenger) Challenge(_ context.Context, url, _, _ string) error {
	c.mu.Lock()
	refused, during := c.refuse[url], c.during[url]
	delete(c.during, url)
	c.mu.Unlock()

	if during != nil {
		during()
	}
	if refused {
		return errors.New("refused")
	}
	return nil
}
