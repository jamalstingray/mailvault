package api

import (
	"bytes"
	"encoding/base64"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/mailvault/mailvault/domain/forward"
	"github.com/mailvault/mailvault/domain/inbox"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const depositPath = "/internal/v1/inbox-messages"

// newDepositServer builds a server with only the internal deposit route's
// collaborator wired. A nil svc leaves the route unwired.
func newDepositServer(t *testing.T, cfg Config, svc InboxService, log *slog.Logger) *testServer {
	t.Helper()
	srv := httptest.NewServer(NewRouter(cfg, Services{Accounts: newFakeAccounts(), Routing: newFakeRouting(), Endpoints: newEndpoints(), Inboxes: svc}, log))
	t.Cleanup(srv.Close)
	return &testServer{Server: srv}
}

// depositBody is a well-formed request, with overrides applied on top.
func depositBody(overrides map[string]any) map[string]any {
	body := map[string]any{
		"inbox_id":        "inbox-1",
		"recipient":       "hello@example.com",
		"received_at":     "2026-01-02T03:04:05Z",
		"idempotency_key": strings.Repeat("ab", 32),
		"ciphertext":      base64.StdEncoding.EncodeToString([]byte(inbox.CiphertextMagic + "\x00\xff")),
	}
	maps.Copy(body, overrides)
	return body
}

func TestInternalDeposit_RequiresTheToken(t *testing.T) {
	svc := &fakeInboxes{stored: true}
	ts := newDepositServer(t, Config{InternalToken: testInternalToken}, svc, testLogger())

	for name, token := range map[string]string{"missing": "", "wrong": "not-the-internal-token"} {
		status, body := ts.do(t, http.MethodPost, depositPath, token, depositBody(nil))
		assert.Equal(t, http.StatusUnauthorized, status, name)
		assert.Equal(t, "unauthorized", body["error"], name)
	}
	assert.Empty(t, svc.called())
}

func TestInternalDeposit_IsUnmountedWithoutATokenOrAService(t *testing.T) {
	for _, tc := range []struct {
		name string
		cfg  Config
		svc  InboxService
	}{
		{"no token", Config{}, &fakeInboxes{}},
		{"no service", Config{InternalToken: testInternalToken}, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ts := newDepositServer(t, tc.cfg, tc.svc, testLogger())
			status, body := ts.do(t, http.MethodPost, depositPath, testInternalToken, depositBody(nil))
			assert.Equal(t, http.StatusNotFound, status)
			assert.Equal(t, "not_found", body["error"])
		})
	}
}

func TestInternalDeposit_StoredAndDuplicate(t *testing.T) {
	for _, tc := range []struct {
		stored bool
		status int
		body   string
	}{
		{true, http.StatusCreated, `{"stored":true}`},
		{false, http.StatusOK, `{"stored":false}`},
	} {
		ts := newDepositServer(t, Config{InternalToken: testInternalToken}, &fakeInboxes{stored: tc.stored}, testLogger())
		status, raw := ts.raw(t, http.MethodPost, depositPath, testInternalToken, depositBody(nil))
		assert.Equal(t, tc.status, status)
		assert.Equal(t, tc.body+"\n", string(raw))
	}
}

func TestInternalDeposit_PassesTheDepositThrough(t *testing.T) {
	svc := &fakeInboxes{stored: true}
	ts := newDepositServer(t, Config{InternalToken: testInternalToken}, svc, testLogger())

	status, raw := ts.raw(t, http.MethodPost, depositPath, testInternalToken, depositBody(nil))

	require.Equal(t, http.StatusCreated, status, "body: %s", raw)
	assert.Equal(t, inbox.Deposit{
		InboxID:        "inbox-1",
		Recipient:      "hello@example.com",
		IdempotencyKey: strings.Repeat("ab", 32),
		ReceivedAt:     testTime,
		Ciphertext:     []byte(inbox.CiphertextMagic + "\x00\xff"),
	}, svc.deposit)
}

func TestInternalDeposit_MapsFailures(t *testing.T) {
	for _, tc := range []struct {
		name   string
		err    error
		status int
		code   string
	}{
		{"not found", inbox.ErrNotFound, http.StatusNotFound, "not_found"},
		{"full", inbox.ErrFull, http.StatusConflict, "inbox_full"},
		{"too large", fmt.Errorf("%w: 9 bytes", inbox.ErrTooLarge), http.StatusRequestEntityTooLarge, "too_large"},
		{"invalid deposit", fmt.Errorf("%w: no inbox id", inbox.ErrInvalidDeposit), http.StatusBadRequest, "validation"},
		{"not ciphertext", inbox.ErrNotCiphertext, http.StatusBadRequest, "validation"},
		{"unmapped", errors.New("connection refused"), http.StatusInternalServerError, "internal"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ts := newDepositServer(t, Config{InternalToken: testInternalToken}, &fakeInboxes{err: tc.err}, testLogger())
			status, body := ts.do(t, http.MethodPost, depositPath, testInternalToken, depositBody(nil))
			assert.Equal(t, tc.status, status)
			assert.Equal(t, tc.code, body["error"])
		})
	}

	for name, body := range map[string]any{
		"malformed json":  `{"inbox_id":`,
		"bad base64":      depositBody(map[string]any{"ciphertext": "%%%"}),
		"bad received_at": depositBody(map[string]any{"received_at": "yesterday"}),
	} {
		t.Run(name, func(t *testing.T) {
			svc := &fakeInboxes{stored: true}
			ts := newDepositServer(t, Config{InternalToken: testInternalToken}, svc, testLogger())
			status, out := ts.do(t, http.MethodPost, depositPath, testInternalToken, body)
			assert.Equal(t, http.StatusBadRequest, status)
			assert.Equal(t, "validation", out["error"])
			assert.Empty(t, svc.called())
		})
	}
}

func TestInternalDeposit_ABodyOverTheLimitIsRefused(t *testing.T) {
	svc := &fakeInboxes{stored: true}
	ts := newDepositServer(t, Config{InternalToken: testInternalToken, InboxMaxMessageBytes: 1024}, svc, testLogger())
	sized := func(n int) map[string]any {
		return depositBody(map[string]any{"ciphertext": base64.StdEncoding.EncodeToString(make([]byte, n))})
	}

	status, body := ts.do(t, http.MethodPost, depositPath, testInternalToken, sized(4<<10))
	assert.Equal(t, http.StatusRequestEntityTooLarge, status)
	assert.Equal(t, "too_large", body["error"])
	assert.Empty(t, svc.called())

	status, _ = ts.do(t, http.MethodPost, depositPath, testInternalToken, sized(1024))
	assert.Equal(t, http.StatusCreated, status, "a message at the limit must fit once encoded")
}

// sqlStateError stands in for a database error, which reports its SQLSTATE and
// may quote the row it failed on.
type sqlStateError struct{ code, text string }

func (e sqlStateError) Error() string    { return e.text }
func (e sqlStateError) SQLState() string { return e.code }

func TestInternalDeposit_LogsOnlyTheOutcomeCode(t *testing.T) {
	const marker = "zeppelin-mailbox-zz"
	recipient := marker + "@example.com"

	for _, tc := range []struct {
		name string
		svc  *fakeInboxes
		body any
		want string // how the line ends, after its time
	}{
		{"stored", &fakeInboxes{stored: true}, depositBody(map[string]any{"recipient": recipient}), `level=INFO msg="internal request" code=ok`},
		{"full", &fakeInboxes{err: inbox.ErrFull}, depositBody(map[string]any{"recipient": recipient}), `level=INFO msg="internal request" code=inbox_full`},
		{"malformed", &fakeInboxes{}, `{"recipient":"` + recipient + `","ciphertext":7}`, `level=INFO msg="internal request" code=validation`},
		{"unmapped", &fakeInboxes{err: errors.New("dbtext " + recipient)}, depositBody(map[string]any{"recipient": recipient}),
			`level=ERROR msg="inbox deposit failed" inbox_id=inbox-1 code=internal cause=other`},
		{"disk full", &fakeInboxes{err: fmt.Errorf("dbtext: %w", sqlStateError{"53100", recipient})}, depositBody(map[string]any{"recipient": recipient}),
			`level=ERROR msg="inbox deposit failed" inbox_id=inbox-1 code=internal cause=sqlstate_53100`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var buf bytes.Buffer
			ts := newDepositServer(t, Config{InternalToken: testInternalToken}, tc.svc, slog.New(slog.NewTextHandler(&buf, nil)))

			_, raw := ts.raw(t, http.MethodPost, depositPath, testInternalToken, tc.body)

			assert.Equal(t, 1, strings.Count(buf.String(), "\n"), "log: %s", buf.String())
			assert.True(t, strings.HasSuffix(buf.String(), " "+tc.want+"\n"), "log: %s", buf.String())
			assert.NotContains(t, buf.String(), marker)
			assert.NotContains(t, buf.String(), "dbtext")
			assert.NotContains(t, buf.String(), "age-encryption")
			assert.NotContains(t, string(raw), marker)
		})
	}
}

func TestResolve_ARouteWithAnInboxNeedsTheCapability(t *testing.T) {
	box := &forward.Inbox{ID: "inbox-1", AgeRecipient: testEndpointRecipient}
	const path = "/internal/v1/resolve?domain=example.test&local_part=hello"

	for name, route := range map[string]forward.Route{
		"inbox only":            {AddressID: "addr-1", Inbox: box},
		"inbox and destination": {AddressID: "addr-1", Inbox: box, Destinations: []string{"dest@elsewhere.test"}},
	} {
		t.Run(name, func(t *testing.T) {
			ts := newTestServer(t, Config{InternalToken: testInternalToken})
			ts.resolver.set("hello", "example.test", route)

			for _, caps := range []string{"", "&caps=", "&caps=other", "&caps=inboxes"} {
				status, body := ts.do(t, http.MethodGet, path+caps, testInternalToken, nil)
				assert.Equal(t, http.StatusConflict, status, caps)
				assert.Equal(t, "capability_required", body["error"], caps)
				assert.NotContains(t, body, "address_id", caps)
			}
			for _, caps := range []string{"&caps=inbox", "&caps=other,inbox"} {
				status, body := ts.do(t, http.MethodGet, path+caps, testInternalToken, nil)
				assert.Equal(t, http.StatusOK, status, caps)
				assert.Equal(t, map[string]any{"id": "inbox-1", "age_recipient": testEndpointRecipient}, body["inbox"], caps)
			}
		})
	}
}

func TestResolve_ARouteWithoutAnInboxIgnoresTheCapability(t *testing.T) {
	ts := newTestServer(t, Config{InternalToken: testInternalToken})
	ts.resolver.set("hello", "example.test", forward.Route{AddressID: "addr-1", Destinations: []string{"dest@elsewhere.test"}})

	for _, caps := range []string{"", "&caps=inbox"} {
		status, body := ts.do(t, http.MethodGet,
			"/internal/v1/resolve?domain=example.test&local_part=hello"+caps, testInternalToken, nil)
		assert.Equal(t, http.StatusOK, status, caps)
		require.Contains(t, body, "inbox", caps)
		assert.Nil(t, body["inbox"], caps)
	}
}

func TestResolve_AnUndecodableQueryIsRefused(t *testing.T) {
	ts := newTestServer(t, Config{InternalToken: testInternalToken})
	ts.resolver.set("hello", "example.test", forward.Route{AddressID: "addr-1", Destinations: []string{"dest@elsewhere.test"}})

	status, body := ts.do(t, http.MethodGet,
		"/internal/v1/resolve?domain=example.test&local_part=hello&caps=%zz", testInternalToken, nil)

	assert.Equal(t, http.StatusBadRequest, status)
	assert.Equal(t, "validation", body["error"])
	assert.NotContains(t, body["message"], "%zz")
}
