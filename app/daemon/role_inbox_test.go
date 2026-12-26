package daemon

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"filippo.io/age"
	"github.com/mailvault/mailvault/app/api"
	"github.com/mailvault/mailvault/domain/inbox"
	"github.com/mailvault/mailvault/internal/testpg"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// --- The encrypted inbox, wired per role ---

func TestBuild_AllRoleWiresTheInboxAndItsDepositor(t *testing.T) {
	if testing.Short() {
		t.Skip("requires docker")
	}

	pool, dsn := testpg.Start(t)
	pool.Close()

	d, err := build(t.Context(), migrationConfig(dsn))
	require.NoError(t, err)
	defer d.pool.Close()
	defer func() { _ = d.httpLn.Close() }()
	defer func() { _ = d.smtpLn.Close() }()

	assert.NotNil(t, d.inboxes)
	assert.NotNil(t, d.depositor, "without a depositor, mail to an address with an inbox bounces")
}

func TestBuild_APIRoleServesInboxesAndDepositsNothing(t *testing.T) {
	if testing.Short() {
		t.Skip("requires docker")
	}

	pool, dsn := testpg.Start(t)
	pool.Close()

	cfg := migrationConfig(dsn)
	cfg.Role = roleAPI
	cfg.InternalToken = testInternalToken

	d, err := build(t.Context(), cfg)
	require.NoError(t, err)
	defer d.pool.Close()
	defer func() { _ = d.httpLn.Close() }()

	assert.NotNil(t, d.inboxes)
	assert.True(t, d.depositor == nil, "the api role receives no mail, so it deposits none")

	ts := httptest.NewServer(d.handler)
	defer ts.Close()

	// 401, not 404: the routes are there.
	apiDo(t, ts, http.MethodGet, "/v1/inboxes", "", nil, http.StatusUnauthorized, nil)
	// 400, not 404: so is the route the smtp role deposits through.
	apiDo(t, ts, http.MethodPost, "/internal/v1/inbox-messages", testInternalToken,
		map[string]any{}, http.StatusBadRequest, nil)

	// The recipient check is wired, and accepts what it should.
	var reg struct {
		APIKey string `json:"api_key"`
	}
	apiDo(t, ts, http.MethodPost, "/v1/register", "", map[string]any{"email": "owner@example.test"}, http.StatusCreated, &reg)
	identity, err := age.GenerateX25519Identity()
	require.NoError(t, err)
	apiDo(t, ts, http.MethodPost, "/v1/inboxes", reg.APIKey,
		map[string]any{"name": "bad", "age_recipient": "age1notakey"}, http.StatusBadRequest, nil)
	apiDo(t, ts, http.MethodPost, "/v1/inboxes", reg.APIKey,
		map[string]any{"name": "main", "age_recipient": identity.Recipient().String()}, http.StatusCreated, nil)
}

// It needs no docker because it asserts the absence of a database.
func TestBuild_SMTPRoleDepositsOverTheAPIWithNoDatabase(t *testing.T) {
	d, err := build(t.Context(), smtpRoleConfig("http://127.0.0.1:1"))
	require.NoError(t, err)
	defer func() { _ = d.httpLn.Close() }()
	defer func() { _ = d.smtpLn.Close() }()

	assert.Nil(t, d.pool)
	assert.Nil(t, d.inboxes)
	assert.NotNil(t, d.depositor)
}

// TestNewRouter_PassesTheInboxMessageLimit: left out, the API falls back to a
// limit of its own, and an operator who raised INBOX_MAX_MESSAGE_BYTES above
// that gets bounces.
func TestNewRouter_PassesTheInboxMessageLimit(t *testing.T) {
	// The use case has no repository, and would refuse this body with a 400
	// because it is not ciphertext. Only the router's body limit answers 413.
	inboxes := inbox.New(nil, inbox.Config{MaxMessageBytes: 1 << 30}, discardLogger())
	ts := httptest.NewServer(newRouter(
		Config{InternalToken: testInternalToken, InboxMaxMessageBytes: 1024},
		api.Services{Inboxes: inboxes}, nil, discardLogger()))
	defer ts.Close()

	deposit := func(size int) map[string]any {
		return map[string]any{
			"inbox_id": "inbox-1", "recipient": "hello@example.com",
			"received_at": "2026-01-02T03:04:05Z", "idempotency_key": strings.Repeat("ab", 32),
			"ciphertext": make([]byte, size),
		}
	}
	const path = "/internal/v1/inbox-messages"
	apiDo(t, ts, http.MethodPost, path, testInternalToken, deposit(1024), http.StatusBadRequest, nil)
	apiDo(t, ts, http.MethodPost, path, testInternalToken, deposit(8<<10), http.StatusRequestEntityTooLarge, nil)
}

func TestRun_ShutdownReleasesHeldWaits(t *testing.T) {
	if testing.Short() {
		t.Skip("requires docker")
	}

	pool, dsn := testpg.Start(t)
	pool.Close()

	cfg := migrationConfig(dsn)
	cfg.Role = roleAPI
	cfg.InternalToken = testInternalToken
	// Well above the 5s allowed below: only releasing the wait can pass.
	cfg.ShutdownTimeout = 15 * time.Second

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	d, err := build(ctx, cfg)
	require.NoError(t, err)
	defer d.pool.Close()

	identity, err := age.GenerateX25519Identity()
	require.NoError(t, err)
	ts := httptest.NewServer(d.handler)
	defer ts.Close()
	var reg struct {
		APIKey string `json:"api_key"`
	}
	apiDo(t, ts, http.MethodPost, "/v1/register", "", map[string]any{"email": "owner@example.test"}, http.StatusCreated, &reg)
	var box struct {
		ID string `json:"id"`
	}
	apiDo(t, ts, http.MethodPost, "/v1/inboxes", reg.APIKey,
		map[string]any{"name": "main", "age_recipient": identity.Recipient().String()}, http.StatusCreated, &box)

	// Tells the test when the request has reached the server.
	arrived := make(chan struct{})
	next := d.handler
	d.handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		close(arrived)
		next.ServeHTTP(w, r)
	})

	runErr := make(chan error, 1)
	go func() { runErr <- run(ctx, cfg, d) }()

	type reply struct {
		status int
		body   string
		err    error
	}
	replies := make(chan reply, 1)
	req, err := http.NewRequest(http.MethodGet,
		"http://"+d.httpLn.Addr().String()+"/v1/inboxes/"+box.ID+"/messages?wait=30", nil)
	require.NoError(t, err)
	req.Header.Set("Authorization", "Bearer "+reg.APIKey)
	go func() {
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			replies <- reply{err: err}
			return
		}
		defer func() { _ = resp.Body.Close() }()
		body, err := io.ReadAll(resp.Body)
		replies <- reply{status: resp.StatusCode, body: string(body), err: err}
	}()

	select {
	case <-arrived:
	case <-time.After(5 * time.Second):
		t.Fatal("the request never reached the server")
	}
	select {
	case r := <-replies:
		t.Fatalf("the request was not held: %+v", r)
	case <-time.After(300 * time.Millisecond):
	}

	cancel()

	deadline := time.After(5 * time.Second)
	select {
	case r := <-replies:
		require.NoError(t, r.err)
		assert.Equal(t, http.StatusOK, r.status)
		assert.JSONEq(t, `{"messages":[],"cursor":0}`, r.body)
	case <-deadline:
		t.Fatal("the held request was not released")
	}
	select {
	case err := <-runErr:
		assert.NoError(t, err)
	case <-deadline:
		t.Fatal("run did not return")
	}
}
