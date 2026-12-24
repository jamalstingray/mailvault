package verify

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// rspamdStubServer starts an httptest server that always responds to
// POST /checkv2 with the given JSON body. It fails the test if the request
// doesn't land on /checkv2, or if the raw message wasn't streamed as the
// request body — pinning property 2.
func rspamdStubServer(t *testing.T, wantRaw []byte, jsonBody string) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/checkv2" {
			t.Errorf("rspamd stub: path = %q, want /checkv2", r.URL.Path)
		}
		if r.Method != http.MethodPost {
			t.Errorf("rspamd stub: method = %q, want POST", r.Method)
		}
		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Errorf("rspamd stub: reading body: %v", err)
		}
		if wantRaw != nil && string(body) != string(wantRaw) {
			t.Errorf("rspamd stub: body = %q, want %q", body, wantRaw)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(jsonBody))
	}))
}

// TestCheckRspamd_SpamVerdict pins property 2: a "reject" action from
// rspamd's JSON verdict maps onto RspamdResult with Status = StatusFail, the
// raw action preserved, and rspamd's own score copied through.
func TestCheckRspamd_SpamVerdict(t *testing.T) {
	raw := []byte("From: spammer@example.com\r\n\r\nbuy now")
	srv := rspamdStubServer(t, raw, `{"score":15.4,"required_score":15.0,"action":"reject"}`)
	defer srv.Close()

	got := CheckRspamd(context.Background(), srv.Client(), srv.URL, Input{Raw: raw})

	if got.Status != StatusFail {
		t.Errorf("Status = %q, want %q", got.Status, StatusFail)
	}
	if got.Action != "reject" {
		t.Errorf("Action = %q, want %q", got.Action, "reject")
	}
	if got.Score != 15.4 {
		t.Errorf("Score = %v, want %v", got.Score, 15.4)
	}
}

// TestCheckRspamd_HamVerdict pins the "no action" side of property 2.
func TestCheckRspamd_HamVerdict(t *testing.T) {
	raw := []byte("From: friend@example.com\r\n\r\nhello")
	srv := rspamdStubServer(t, raw, `{"score":0.5,"required_score":15.0,"action":"no action"}`)
	defer srv.Close()

	got := CheckRspamd(context.Background(), srv.Client(), srv.URL, Input{Raw: raw})

	if got.Status != StatusPass {
		t.Errorf("Status = %q, want %q", got.Status, StatusPass)
	}
	if got.Action != "no action" {
		t.Errorf("Action = %q, want %q", got.Action, "no action")
	}
}

// TestCheckRspamd_ConnectionFailure pins property 3 for a connection that
// cannot be established at all: it must yield StatusTempError, never an
// error CheckRspamd panics or crashes on, and never anything that looks like
// a confident verdict.
func TestCheckRspamd_ConnectionFailure(t *testing.T) {
	srv := rspamdStubServer(t, nil, `{}`)
	closedURL := srv.URL
	srv.Close() // connection refused: nothing is listening anymore

	got := CheckRspamd(context.Background(), http.DefaultClient, closedURL, Input{Raw: []byte("x")})

	if got.Status != StatusTempError {
		t.Errorf("Status = %q, want %q", got.Status, StatusTempError)
	}
	if got.Err == "" {
		t.Error("Err is empty, want a diagnostic")
	}
	if got.Action != "" {
		t.Errorf("Action = %q, want empty on failure", got.Action)
	}
}

// TestCheckRspamd_Timeout pins property 3 for a slow rspamd: the call must
// yield StatusTempError once ctx's deadline passes, not block forever and
// not surface a context error as a crash.
func TestCheckRspamd_Timeout(t *testing.T) {
	block := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		<-block // never responds within the test's timeout below
	}))
	// Deferred in this order (LIFO) so block closes — unblocking the
	// handler — before srv.Close() runs: Close() waits for in-flight
	// connections to finish, and the handler above can't finish until block
	// closes, so registering these the other way around deadlocks the test
	// itself on every run, independent of whatever CheckRspamd does.
	defer srv.Close()
	defer close(block)

	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()

	got := CheckRspamd(ctx, srv.Client(), srv.URL, Input{Raw: []byte("x")})

	if got.Status != StatusTempError {
		t.Errorf("Status = %q, want %q", got.Status, StatusTempError)
	}
	if got.Err == "" {
		t.Error("Err is empty, want a diagnostic")
	}
}

// TestCheckRspamd_MalformedJSON pins property 3 for a response that isn't
// valid JSON at all.
func TestCheckRspamd_MalformedJSON(t *testing.T) {
	srv := rspamdStubServer(t, nil, `{not json`)
	defer srv.Close()

	got := CheckRspamd(context.Background(), srv.Client(), srv.URL, Input{Raw: []byte("x")})

	if got.Status != StatusTempError {
		t.Errorf("Status = %q, want %q", got.Status, StatusTempError)
	}
	if got.Err == "" {
		t.Error("Err is empty, want a diagnostic")
	}
}

// TestCheckRspamd_NonOKStatus pins property 3 for a non-200 HTTP response
// (e.g. rspamd itself erroring, or a misconfigured URL landing on the wrong
// service entirely).
func TestCheckRspamd_NonOKStatus(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer srv.Close()

	got := CheckRspamd(context.Background(), srv.Client(), srv.URL, Input{Raw: []byte("x")})

	if got.Status != StatusTempError {
		t.Errorf("Status = %q, want %q", got.Status, StatusTempError)
	}
	if got.Err == "" {
		t.Error("Err is empty, want a diagnostic")
	}
}

// TestCheckRspamd_ResponseBodyIsBounded pins the review's finding 3: the
// response body read must be bounded (io.LimitReader over
// rspamdMaxResponseBytes), not merely hoped to be small in practice.
// RSPAMD_URL is operator configuration rather than attacker input, but a
// misbehaving rspamd — or a URL accidentally pointed at an unrelated
// service that happens to answer 200 — must not be able to drive an
// unbounded read/allocation on a path that runs once per inbound message.
//
// The stub below writes a JSON object whose "padding" field alone is well
// over rspamdMaxResponseBytes before the object (and the real "action"
// field after it) ever closes. If the read were unbounded, the full,
// well-formed JSON would decode successfully and "action" would come
// through normally. With the bound in place, the decoder only ever sees the
// first rspamdMaxResponseBytes bytes — a truncated, unterminated JSON
// string — so decoding fails and CheckRspamd reports StatusTempError
// instead. That difference is what this test actually discriminates on;
// removing the io.LimitReader wrapping would flip it to a false pass.
func TestCheckRspamd_ResponseBodyIsBounded(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"padding":"`))
		padding := strings.Repeat("x", rspamdMaxResponseBytes+(1<<20)) // well over the cap
		_, _ = w.Write([]byte(padding))
		_, _ = w.Write([]byte(`","score":1.0,"action":"reject"}`))
	}))
	defer srv.Close()

	got := CheckRspamd(context.Background(), srv.Client(), srv.URL, Input{Raw: []byte("x")})

	if got.Status != StatusTempError {
		t.Fatalf("Status = %q, want %q — a response beyond rspamdMaxResponseBytes should be truncated and fail to decode, not succeed with the real \"action\" field it never reached", got.Status, StatusTempError)
	}
	if got.Action == "reject" {
		t.Fatal("Action = \"reject\" — the response body read was not bounded; the full oversized body was decoded")
	}
}

// TestCheckRspamd_ContentQuotingSymbolsNotStored pins property 6: rspamd's
// "symbols" map, which quotes matched message content, must not survive into
// RspamdResult in any form. This is the property most likely to be violated
// by the "obvious" implementation (json.Unmarshal into a map, or logging the
// raw response body) — this test would catch either.
func TestCheckRspamd_ContentQuotingSymbolsNotStored(t *testing.T) {
	const secret = "the-quick-brown-fox-jumps-over-the-lazy-dog-SECRET-MESSAGE-BODY-TEXT"
	body := fmt.Sprintf(`{
		"score": 12.0,
		"required_score": 15.0,
		"action": "add header",
		"symbols": {
			"BAYES_SPAM": {"name":"BAYES_SPAM","score":3.0,"options":["%s"]}
		},
		"message-id": "%s"
	}`, secret, secret)

	raw := []byte("From: a@example.com\r\n\r\nbody")
	srv := rspamdStubServer(t, raw, body)
	defer srv.Close()

	got := CheckRspamd(context.Background(), srv.Client(), srv.URL, Input{Raw: raw})

	if got.Action != "add header" {
		t.Fatalf("Action = %q, want %q (sanity: the intended fields must still decode)", got.Action, "add header")
	}
	if got.Score != 12.0 {
		t.Fatalf("Score = %v, want %v (sanity)", got.Score, 12.0)
	}

	// RspamdResult only has four fields (Status, Score, Action, Err); this
	// dump is a belt-and-braces check that none of them, individually or via
	// %+v, ever carries the secret through — a %+v dump is exactly the shape
	// a log line or a stored auth_results blob would take.
	dump := fmt.Sprintf("%+v", got)
	if strings.Contains(dump, secret) {
		t.Fatalf("RspamdResult retained content-quoting symbol data: %s", dump)
	}
	if strings.Contains(got.Err, secret) || strings.Contains(got.Action, secret) {
		t.Fatalf("RspamdResult field carries the secret directly: %+v", got)
	}
}

// TestCheckRspamd_EmptyURL is a defensive property: CheckRspamd itself must
// not attempt a request when handed an empty url (belt-and-braces alongside
// the Verifier-level gating in TestVerify_RspamdURLUnset_NoClientNoCall
// below, which is the property that actually matters in production — this
// only proves CheckRspamd doesn't panic or misbehave if ever called with one
// directly).
func TestCheckRspamd_EmptyURL(t *testing.T) {
	got := CheckRspamd(context.Background(), http.DefaultClient, "", Input{Raw: []byte("x")})

	if got != (RspamdResult{}) {
		t.Errorf("CheckRspamd with empty url = %+v, want zero value", got)
	}
}

// TestVerify_RspamdURLUnset_NoClientNoCall pins property 1 directly: with
// RspamdURL unset, New must not construct an HTTP client at all (checked via
// the unexported field — this test lives in the same package precisely so it
// can), and Verify must never dial out, not just "return an empty result by
// coincidence". The stub server below asserts zero requests ever land on it.
func TestVerify_RspamdURLUnset_NoClientNoCall(t *testing.T) {
	var hit bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hit = true
		_, _ = w.Write([]byte(`{"score":0,"action":"no action"}`))
	}))
	defer srv.Close()

	cfg := DefaultConfig()
	cfg.RspamdURL = "" // explicit: this is the property under test
	log, _ := testLogger()
	v := New(cfg, &fakeResolver{}, log)

	if v.rspamdClient != nil {
		t.Fatal("New constructed an HTTP client despite RspamdURL being unset")
	}

	res := v.Verify(context.Background(), Input{
		RemoteIP:   nil,
		HeloDomain: "example.com",
		MailFrom:   "a@example.com",
		Raw:        []byte("From: a@example.com\r\n\r\nbody"),
	})

	if hit {
		t.Fatal("rspamd stub server received a request despite RspamdURL being unset")
	}
	if res.Rspamd != (RspamdResult{}) {
		t.Errorf("Result.Rspamd = %+v, want zero value", res.Rspamd)
	}
	_ = srv.URL // srv is never referenced by cfg on purpose
}

// TestVerify_RspamdURLSet_ClientConstructedAndCalled is the positive
// counterpart: with RspamdURL set, New must build an HTTP client, and Verify
// must actually call rspamd and thread its verdict into Result.Rspamd.
func TestVerify_RspamdURLSet_ClientConstructedAndCalled(t *testing.T) {
	var hit bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hit = true
		_, _ = w.Write([]byte(`{"score":1.2,"action":"no action"}`))
	}))
	defer srv.Close()

	cfg := DefaultConfig()
	cfg.RspamdURL = srv.URL
	log, _ := testLogger()
	v := New(cfg, &fakeResolver{}, log)

	if v.rspamdClient == nil {
		t.Fatal("New did not construct an HTTP client despite RspamdURL being set")
	}

	res := v.Verify(context.Background(), Input{
		RemoteIP:   nil,
		HeloDomain: "example.com",
		MailFrom:   "a@example.com",
		Raw:        []byte("From: a@example.com\r\n\r\nbody"),
	})

	if !hit {
		t.Fatal("rspamd stub server never received a request despite RspamdURL being set")
	}
	if res.Rspamd.Status != StatusPass || res.Rspamd.Action != "no action" {
		t.Errorf("Result.Rspamd = %+v, want a pass verdict threaded through", res.Rspamd)
	}
}

// TestVerify_RspamdTimeoutShorterThanPipeline pins property 4: a slow
// rspamd must degrade to "no opinion" (StatusTempError, absorbed by Decide's
// rspamd rule as "no signal") well before cfg.Timeout, the pipeline's own
// deadline, would have fired — not consume the whole verification budget.
func TestVerify_RspamdTimeoutShorterThanPipeline(t *testing.T) {
	block := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		<-block
	}))
	// See TestCheckRspamd_Timeout's identical comment: this ordering (LIFO)
	// unblocks the handler before Close() waits on it.
	defer srv.Close()
	defer close(block)

	cfg := DefaultConfig()
	cfg.RspamdURL = srv.URL
	cfg.RspamdTimeout = 50 * time.Millisecond
	cfg.Timeout = 10 * time.Second // deliberately long; the rspamd call must not need it
	log, _ := testLogger()
	v := New(cfg, &fakeResolver{}, log)

	start := time.Now()
	res := v.Verify(context.Background(), Input{
		HeloDomain: "example.com",
		MailFrom:   "a@example.com",
		Raw:        []byte("From: a@example.com\r\n\r\nbody"),
	})
	elapsed := time.Since(start)

	if elapsed > 2*time.Second {
		t.Fatalf("Verify took %s, want well under cfg.Timeout — rspamd's own shorter timeout should have cut it off", elapsed)
	}
	if res.Rspamd.Status != StatusTempError {
		t.Errorf("Result.Rspamd.Status = %q, want %q", res.Rspamd.Status, StatusTempError)
	}
	// A temp-erroring, optional rspamd must never turn into ActionTempFail
	// on its own — property 3, pinned again here at the Verify level (not
	// just Decide's unit tests) because this is the path production
	// actually calls.
	if res.Action == ActionTempFail {
		t.Errorf("Action = %q — an rspamd timeout must never defer delivery on its own", res.Action)
	}
}

// The other four Verify-level tests above reuse &fakeResolver{} (declared in
// resolver_test.go), the DNS test double shared across this package's
// _test.go files — its zero value answers every query as NXDOMAIN, which is
// exactly "cheap and uninteresting" for tests whose subject is the rspamd
// wiring, not SPF/DKIM/DMARC/DNSBL.
