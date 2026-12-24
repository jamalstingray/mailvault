package smtpd

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/emersion/go-smtp"
	"github.com/mailvault/mailvault/domain/forward"
	"github.com/mailvault/mailvault/domain/verify"
	"github.com/mailvault/mailvault/internal/testcert"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// fakeDeliverer stands in for the forward use case.
type fakeDeliverer struct {
	mu sync.Mutex

	// known maps a recipient address to the route it should resolve to.
	known map[string]forward.Route
	// deliverErr, when set, is returned by every Deliver call.
	deliverErr error
	// deliverHook, when set, runs inside Deliver before anything is
	// recorded. It exists for the timeout tests, which need Deliver to take
	// measurable time so that the state recorded below is observed AFTER
	// that time has passed.
	deliverHook func()

	// ctxHadDeadline and ctxLive describe the context the session handed to
	// the last Deliver call, sampled once deliverHook has returned. They are
	// recorded here, under the fake's own mutex, rather than assigned to a
	// captured local inside the hook: the hook runs on the session's
	// goroutine and the assertions run on the test's, so a captured local
	// would be an unsynchronised cross-goroutine read that happens to work.
	ctxHadDeadline bool
	ctxLive        bool

	resolveCalls []string
	delivered    [][]byte
	// deliveredTo holds one entry per Deliver call: the AddressIDs of every
	// route that call carried. It is [][]string rather than []string
	// precisely because DATA now makes exactly ONE Deliver call for the
	// whole transaction — a flat list could not tell "one call with two
	// routes" from "two calls with one route each", which is the property
	// the multi-recipient tests below exist to pin.
	deliveredTo  [][]string
	deliveredEnv []forward.Envelope
}

func (f *fakeDeliverer) Resolve(_ context.Context, addr string) (forward.Route, error) {
	f.mu.Lock()
	defer f.mu.Unlock()

	f.resolveCalls = append(f.resolveCalls, addr)
	if r, ok := f.known[addr]; ok {
		return r, nil
	}
	return forward.Route{}, forward.ErrRecipientNotFound
}

func (f *fakeDeliverer) Deliver(ctx context.Context, routes []forward.Route, raw []byte, env forward.Envelope) error {
	if f.deliverHook != nil {
		f.deliverHook()
	}

	f.mu.Lock()
	defer f.mu.Unlock()

	// Sampled before the error branch below, so a failing delivery still
	// records what deadline it was given.
	_, f.ctxHadDeadline = ctx.Deadline()
	f.ctxLive = ctx.Err() == nil

	if f.deliverErr != nil {
		return f.deliverErr
	}

	ids := make([]string, len(routes))
	for i, r := range routes {
		ids[i] = r.AddressID
	}
	f.delivered = append(f.delivered, append([]byte(nil), raw...))
	f.deliveredTo = append(f.deliveredTo, ids)
	f.deliveredEnv = append(f.deliveredEnv, env)

	return nil
}

func (f *fakeDeliverer) snapshot() (delivered [][]byte, to [][]string, resolves []string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.delivered, f.deliveredTo, f.resolveCalls
}

// ctxSnapshot reports what the last Deliver call's context looked like once
// deliverHook had run.
func (f *fakeDeliverer) ctxSnapshot() (hadDeadline, live bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.ctxHadDeadline, f.ctxLive
}

// fakeVerifier stands in for the anti-spam pipeline. It returns a fixed
// Result on every call and records every Input it was given, so a test can
// assert both what the session did with the verdict and what it assembled
// for the pipeline to check.
type fakeVerifier struct {
	result verify.Result

	mu     sync.Mutex
	inputs []verify.Input
	calls  int
}

func (f *fakeVerifier) Verify(_ context.Context, in verify.Input) verify.Result {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.inputs = append(f.inputs, in)
	f.calls++
	return f.result
}

func (f *fakeVerifier) snapshot() (inputs []verify.Input, calls int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.inputs, f.calls
}

func testConfig() Config {
	return Config{
		Hostname:        "mail.test",
		TLSMode:         TLSOff,
		MaxMessageBytes: 1 << 20,
		MaxRecipients:   5,
		ReadTimeout:     10 * time.Second,
		WriteTimeout:    10 * time.Second,
		RatePerMinute:   600,
		RateBurst:       50,
		OpTimeout:       5 * time.Second,
		// Discards limitedListener's accept-time refusal logging (Config.Logger)
		// so a test that never goes through New — and so never gets this set
		// automatically — doesn't fall back to slog.Default() and spew to
		// stderr on an ordinary refusal.
		Logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
	}
}

// startServer runs a server on a loopback port and returns its address.
//
// It binds through Listen(cfg) — the same path production uses via
// Server.Listen — rather than a bare net.Listen, so every test built on this
// helper exercises the real L0 accept-time controls (rate limit, concurrency
// caps, connection lifetime) with whatever values cfg sets. A bare
// net.Listen here would leave testConfig()'s RatePerMinute/RateBurst dead on
// every test that uses this helper — exactly the gap that let a future
// Server.Serve(someListener) silently drop L0 with no compile error and no
// failing test.
func startServer(t *testing.T, cfg Config, d Deliverer) string {
	t.Helper()

	cfg.Addr = "127.0.0.1:0"

	srv, err := New(cfg, d, slog.New(slog.NewTextHandler(io.Discard, nil)))
	require.NoError(t, err)

	// srv.Listen(), not the package-level Listen(cfg): this is the sanctioned
	// pairing (see Server.Listen's doc comment), and using it here means
	// every test built on this helper also covers that method, not just the
	// one protected test that calls the package-level function directly.
	ln, err := srv.Listen()
	require.NoError(t, err)

	done := make(chan error, 1)
	go func() { done <- srv.Serve(ln) }()

	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(ctx)
		select {
		case err := <-done:
			assert.NoError(t, err, "Serve should return nil after Shutdown")
		case <-time.After(5 * time.Second):
			t.Error("Serve did not return within 5s of Shutdown")
		}
	})

	return ln.Addr().String()
}

// startTLSServer wires a throwaway certificate into cfg (TLSCert/TLSKey) and
// starts the server via startServer. The caller sets cfg.TLSMode
// (TLSStartTLS or TLSImplicit) before calling this — both modes need a
// certificate to serve, and generating a fresh one per call keeps every test
// built on this helper independent of the others.
func startTLSServer(t *testing.T, cfg Config, d Deliverer) (addr string) {
	t.Helper()

	certPath, keyPath := testcert.Write(t, t.TempDir(), 1, "mail.test")
	cfg.TLSCert, cfg.TLSKey = certPath, keyPath

	return startServer(t, cfg, d)
}

func TestSessionDeliversAMessageToAKnownRecipient(t *testing.T) {
	fake := &fakeDeliverer{known: map[string]forward.Route{
		"hello@example.com": {AddressID: "a1", Destinations: []string{"x@dest.test"}},
	}}
	addr := startServer(t, testConfig(), fake)

	c, err := smtp.Dial(addr)
	require.NoError(t, err)
	defer func() { _ = c.Close() }()

	require.NoError(t, c.Hello("client.test"))
	require.NoError(t, c.Mail("sender@remote.test", nil))
	require.NoError(t, c.Rcpt("hello@example.com", nil))

	body := "Subject: hi\r\n\r\nthe body\r\n"
	w, err := c.Data()
	require.NoError(t, err)
	_, err = io.WriteString(w, body)
	require.NoError(t, err)
	require.NoError(t, w.Close())
	require.NoError(t, c.Quit())

	delivered, to, _ := fake.snapshot()
	require.Len(t, delivered, 1)
	assert.Equal(t, [][]string{{"a1"}}, to)
	assert.Equal(t, body, string(delivered[0]),
		"the use case must receive the raw RFC822 bytes, unparsed and unmodified")
}

func TestSessionDedupesTheSameRecipientNamedTwice(t *testing.T) {
	// RCPT TO for the same mailbox twice in one transaction must deliver once,
	// not twice: go-smtp does not dedupe, and neither did the delivery loop
	// before this fix, so a repeated recipient stored the same message
	// twice.
	fake := &fakeDeliverer{known: map[string]forward.Route{
		"hello@example.com": {AddressID: "a1", Destinations: []string{"x@dest.test"}},
	}}
	addr := startServer(t, testConfig(), fake)

	c, err := smtp.Dial(addr)
	require.NoError(t, err)
	defer func() { _ = c.Close() }()

	require.NoError(t, c.Hello("client.test"))
	require.NoError(t, c.Mail("sender@remote.test", nil))
	require.NoError(t, c.Rcpt("hello@example.com", nil))
	require.NoError(t, c.Rcpt("hello@example.com", nil), "a repeated recipient must still get 250")

	w, err := c.Data()
	require.NoError(t, err)
	_, err = io.WriteString(w, "Subject: hi\r\n\r\nbody\r\n")
	require.NoError(t, err)
	require.NoError(t, w.Close())

	delivered, to, _ := fake.snapshot()
	require.Len(t, delivered, 1, "the same mailbox named twice must be delivered to once")
	assert.Equal(t, [][]string{{"a1"}}, to)
}

func TestSessionDedupesDistinctCatchAllLocalPartsByAddressID(t *testing.T) {
	// The case that matters: on a catch-all domain, several DISTINCT
	// unmatched local parts all resolve to the same AddressID. Deduping on
	// the recipient string (rather than AddressID) would let every one of
	// them through as a "new" recipient, so one connection — one rate-limit
	// token — could multiply the outbound copies relayed to that one
	// mailbox by however many distinct strings the client cares to send.
	// This test fails if dedupe is keyed on the string.
	fake := &fakeDeliverer{known: map[string]forward.Route{
		"one@example.com":   {AddressID: "catchall-1", Destinations: []string{"x@dest.test"}, ViaCatchAll: true},
		"two@example.com":   {AddressID: "catchall-1", Destinations: []string{"x@dest.test"}, ViaCatchAll: true},
		"three@example.com": {AddressID: "catchall-1", Destinations: []string{"x@dest.test"}, ViaCatchAll: true},
	}}
	addr := startServer(t, testConfig(), fake)

	c, err := smtp.Dial(addr)
	require.NoError(t, err)
	defer func() { _ = c.Close() }()

	require.NoError(t, c.Hello("client.test"))
	require.NoError(t, c.Mail("sender@remote.test", nil))
	require.NoError(t, c.Rcpt("one@example.com", nil))
	require.NoError(t, c.Rcpt("two@example.com", nil))
	require.NoError(t, c.Rcpt("three@example.com", nil))

	w, err := c.Data()
	require.NoError(t, err)
	_, err = io.WriteString(w, "Subject: hi\r\n\r\nbody\r\n")
	require.NoError(t, err)
	require.NoError(t, w.Close())

	delivered, to, _ := fake.snapshot()
	require.Len(t, delivered, 1,
		"three distinct local parts resolving to the same catch-all AddressID must deliver once, not three times")
	assert.Equal(t, [][]string{{"catchall-1"}}, to)
}

func TestSessionRejectsAnUnknownRecipientAtRcptTo(t *testing.T) {
	// The L0 control. Rejecting here — before DATA — is what stops
	// a dictionary attack from costing bandwidth.
	fake := &fakeDeliverer{known: map[string]forward.Route{}}
	addr := startServer(t, testConfig(), fake)

	c, err := smtp.Dial(addr)
	require.NoError(t, err)
	defer func() { _ = c.Close() }()

	require.NoError(t, c.Hello("client.test"))
	require.NoError(t, c.Mail("sender@remote.test", nil))

	err = c.Rcpt("nobody@example.com", nil)

	require.Error(t, err)
	assertSMTPCode(t, err, 550)

	delivered, _, resolves := fake.snapshot()
	assert.Empty(t, delivered, "nothing may be delivered")
	assert.Equal(t, []string{"nobody@example.com"}, resolves)
}

func TestSessionMapsResolutionFailuresToDistinctReplies(t *testing.T) {
	cases := []struct {
		name string
		err  error
		code int
	}{
		{"unknown recipient", forward.ErrRecipientNotFound, 550},
		{"unknown domain", forward.ErrDomainNotFound, 550},
		{"unverified domain", forward.ErrDomainNotVerified, 550},
		{"malformed address", forward.ErrInvalidAddress, 550},
		{"database down", errors.New("connection refused"), 451},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fake := &resolveErrDeliverer{err: tc.err}
			addr := startServer(t, testConfig(), fake)

			c, err := smtp.Dial(addr)
			require.NoError(t, err)
			defer func() { _ = c.Close() }()

			require.NoError(t, c.Hello("client.test"))
			require.NoError(t, c.Mail("sender@remote.test", nil))

			err = c.Rcpt("someone@example.com", nil)

			require.Error(t, err)
			assertSMTPCode(t, err, tc.code)
		})
	}
}

func TestSessionMapsDeliveryFailuresToReplyCodes(t *testing.T) {
	// A forwarding failure that can never succeed on retry must bounce now
	// (554); everything else must ask the sender to try again (451). Getting
	// this backwards is expensive in both directions: a wrong 451 makes a
	// sender retry a hopeless message for the life of its queue, and a wrong
	// 554 throws away a message a working relay would have accepted a minute
	// later.
	cases := []struct {
		name string
		err  error
		code int
	}{
		{"relay refused permanently", forward.ErrRelayPermanent, 554},
		{"loop guard tripped", forward.ErrTooManyHops, 554},
		{"endpoint post refused permanently", forward.ErrPostPermanent, 554},
		{"relay unreachable", forward.ErrRelayTemporary, 451},
		{"endpoint post failed temporarily", forward.ErrPostTemporary, 451},
		{"database down", errors.New("db down"), 451},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fake := &fakeDeliverer{
				known:      map[string]forward.Route{"hello@example.com": {AddressID: "a1", Destinations: []string{"x@dest.test"}}},
				deliverErr: tc.err,
			}
			addr := startServer(t, testConfig(), fake)

			err := sendOne(t, addr, "hello@example.com")

			require.Error(t, err)
			assertSMTPCode(t, err, tc.code)
		})
	}
}

// zeroSinkRepo resolves every recipient to a route with no destinations and
// no endpoints — what the resolve SQL actually returns for an endpoint-only
// address whose only endpoint is still pending (it filters to
// state = 'verified') or has just been deleted.
type zeroSinkRepo struct{}

func (zeroSinkRepo) ResolveRecipient(_ context.Context, domain, localPart string) (forward.Route, error) {
	return forward.Route{AddressID: "addr-1", Recipient: localPart + "@" + domain}, nil
}

// norelay records nothing and refuses nothing: a route with no destinations
// must never reach it at all.
type norelay struct{ calls int }

func (r *norelay) Send(context.Context, string, []string, []byte) ([]forward.Outcome, error) {
	r.calls++
	return nil, nil
}

func TestSessionAnswers451ForAnAddressWithNoLiveSink(t *testing.T) {
	// The seam test: everything above runs against fakeDeliverer, so nothing
	// else here would notice if the real use case started returning nil for
	// a message it neither relayed nor posted. This one wires the real
	// *forward.UseCase behind the session — it satisfies Deliverer
	// structurally, which is the whole reason that interface is declared at
	// this consumer — and asks what an SMTP client is actually told.
	//
	// 451, never 250. A 250 is this server taking responsibility for a
	// message it then drops: no relay, no POST, no bounce, no retry. 451
	// hands it back to the sender, whose retry succeeds as soon as the
	// endpoint verifies. It is said at RCPT, before any message is sent.
	relay := &norelay{}
	uc := forward.New(zeroSinkRepo{}, relay, nil, nil, forward.Config{Hostname: "mail.test"},
		slog.New(slog.NewTextHandler(io.Discard, nil)))
	addr := startServer(t, testConfig(), uc)

	c, err := smtp.Dial(addr)
	require.NoError(t, err)
	defer func() { _ = c.Close() }()

	require.NoError(t, c.Hello("client.test"))
	require.NoError(t, c.Mail("sender@remote.test", nil))
	err = c.Rcpt("hello@example.com", nil)

	require.Error(t, err, "a message with nowhere to go must not be accepted with 250")
	assertSMTPCode(t, err, 451)
	assert.Zero(t, relay.calls, "nothing was relayed, which is exactly why 250 would be a lie")
}

// oneSinkRepo resolves "healthy" to a route with a destination and every
// other local part to a route with no sink at all.
type oneSinkRepo struct{}

func (oneSinkRepo) ResolveRecipient(_ context.Context, _, localPart string) (forward.Route, error) {
	if localPart == "healthy" {
		return forward.Route{AddressID: "addr-healthy", Destinations: []string{"x@dest.test"}}, nil
	}
	return forward.Route{AddressID: "addr-sinkless"}, nil
}

func TestSessionDefersOnlyTheRecipientWithNoLiveSink(t *testing.T) {
	// Refused at RCPT with 451, so the sender retries that recipient alone.
	// Accepting it would make DATA defer the whole transaction, and a
	// healthy recipient named beside it would never get the message. The
	// real use case is wired in because the reply depends on how the session
	// treats the error it actually returns.
	relay := &norelay{}
	uc := forward.New(oneSinkRepo{}, relay, nil, nil, forward.Config{Hostname: "mail.test"},
		slog.New(slog.NewTextHandler(io.Discard, nil)))
	addr := startServer(t, testConfig(), uc)

	c, err := smtp.Dial(addr)
	require.NoError(t, err)
	defer func() { _ = c.Close() }()

	require.NoError(t, c.Hello("client.test"))
	require.NoError(t, c.Mail("sender@remote.test", nil))

	err = c.Rcpt("sinkless@example.com", nil)
	require.Error(t, err)
	assertSMTPCode(t, err, 451)

	require.NoError(t, c.Rcpt("healthy@example.com", nil))
	w, err := c.Data()
	require.NoError(t, err)
	_, err = io.WriteString(w, "Subject: hi\r\n\r\nbody\r\n")
	require.NoError(t, err)
	require.NoError(t, w.Close())

	assert.Equal(t, 1, relay.calls, "the healthy recipient's message was relayed")
}

func TestSessionFailsTheWholeTransactionIfDeliveryFails(t *testing.T) {
	// SMTP has one reply for the whole DATA command, so a message accepted
	// for several recipients cannot be half-accepted: forward.Deliver
	// collapses the per-destination outcomes into one error, and the session
	// turns that into one reply.
	fake := &fakeDeliverer{
		known: map[string]forward.Route{
			"a@example.com": {AddressID: "a1", Destinations: []string{"x@dest.test"}},
			"b@example.com": {AddressID: "a2", Destinations: []string{"y@dest.test"}},
		},
		deliverErr: forward.ErrRelayTemporary,
	}
	addr := startServer(t, testConfig(), fake)

	c, err := smtp.Dial(addr)
	require.NoError(t, err)
	defer func() { _ = c.Close() }()

	require.NoError(t, c.Hello("client.test"))
	require.NoError(t, c.Mail("sender@remote.test", nil))
	require.NoError(t, c.Rcpt("a@example.com", nil))
	require.NoError(t, c.Rcpt("b@example.com", nil))

	w, err := c.Data()
	require.NoError(t, err)
	_, err = io.WriteString(w, "Subject: hi\r\n\r\nbody\r\n")
	require.NoError(t, err)
	err = w.Close()

	require.Error(t, err, "a partial failure must not be reported as success")
	assertSMTPCode(t, err, 451)
}

func TestSessionDeliversOnceWithEveryAcceptedRoute(t *testing.T) {
	// The whole point of the cutover: DATA hands forward.Deliver ONE call
	// carrying every accepted route, so the message is relayed in a single
	// outbound transaction with a deduplicated destination list. A per-
	// recipient loop would relay the same bytes N times and produce N
	// Received: prefixes' worth of outbound traffic for one inbound message.
	fake := &fakeDeliverer{
		known: map[string]forward.Route{
			"a@example.com": {AddressID: "a1", Destinations: []string{"x@dest.test"}},
			"b@example.com": {AddressID: "a2", Destinations: []string{"y@dest.test"}},
		},
	}
	addr := startServer(t, testConfig(), fake)

	c, err := smtp.Dial(addr)
	require.NoError(t, err)
	defer func() { _ = c.Close() }()

	require.NoError(t, c.Hello("client.test"))
	require.NoError(t, c.Mail("sender@remote.test", nil))
	require.NoError(t, c.Rcpt("a@example.com", nil))
	require.NoError(t, c.Rcpt("b@example.com", nil))

	w, err := c.Data()
	require.NoError(t, err)
	_, err = io.WriteString(w, "Subject: hi\r\n\r\nbody\r\n")
	require.NoError(t, err)
	require.NoError(t, w.Close())

	delivered, to, _ := fake.snapshot()
	require.Len(t, delivered, 1, "two recipients must produce ONE Deliver call, not two")
	assert.Equal(t, [][]string{{"a1", "a2"}}, to,
		"the single Deliver call must carry every accepted route")
}

func TestSessionRepliesLeakNothingAboutTheMessage(t *testing.T) {
	// Every reply the server can produce must be safe to show a stranger. A
	// reply that echoed a subject or a header would turn SMTP into an oracle
	// over mail this server is only meant to pass through — readable by
	// anyone who can open a connection to port 25.
	fake := &fakeDeliverer{
		known:      map[string]forward.Route{"hello@example.com": {AddressID: "a1", Destinations: []string{"x@dest.test"}}},
		deliverErr: errors.New("pq: duplicate key value violates unique constraint on subject 'quarterly-numbers'"),
	}
	addr := startServer(t, testConfig(), fake)

	err := sendOne(t, addr, "hello@example.com")

	require.Error(t, err)
	assert.NotContains(t, err.Error(), "quarterly-numbers")
	assert.NotContains(t, err.Error(), "duplicate key")
}

// TestRejectedRcptIsNotLogged is the log-side sibling of the test above, for
// the one command that runs before any message exists.
//
// A rejected RCPT TO is the most common line this server writes, and it is
// the only one whose content an unauthenticated stranger picks: mail to
// someone at a domain hosted here names a real person's real address, and a
// dictionary attack names whatever an attacker chose — which then lands in
// the operator's log aggregator. Both the recipient string and the error
// text must stay out (the sentinels embed the address with %q, so logging
// err.Error() leaks it just as surely as logging `to`); a fixed reason token
// is what an operator actually needs to diagnose "why is my mail bouncing".
func TestRejectedRcptIsNotLogged(t *testing.T) {
	logs := &syncLogBuffer{}
	srv, err := New(func() Config { c := testConfig(); c.Addr = "127.0.0.1:0"; return c }(),
		&fakeDeliverer{}, slog.New(slog.NewTextHandler(logs, nil)))
	require.NoError(t, err)

	ln, err := srv.Listen()
	require.NoError(t, err)
	done := make(chan error, 1)
	go func() { done <- srv.Serve(ln) }()
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(ctx)
		assert.NoError(t, <-done, "Serve should return nil after Shutdown")
	})

	c, err := smtp.Dial(ln.Addr().String())
	require.NoError(t, err)
	defer func() { _ = c.Close() }()
	require.NoError(t, c.Hello("client.test"))
	require.NoError(t, c.Mail("sender@remote.test", nil))

	const victim = "ceo.private.alias@example.com"
	require.Error(t, c.Rcpt(victim, nil))

	logText := logs.String()
	require.Contains(t, logText, "recipient rejected",
		"the rejection must still be logged, or the scan below proves nothing")
	assert.NotContains(t, logText, victim,
		"the rejected recipient address must never reach the log")
	assert.NotContains(t, logText, "ceo.private.alias",
		"nor its local part on its own")
	assert.Contains(t, logText, "recipient_not_found",
		"an operator still needs to know why it was refused")
	assert.Contains(t, logText, "domain=example.com",
		"the domain is public in DNS and names no person, and it is what an "+
			"operator needs to answer which domains are being tried")
}

// TestRejectReasonCoversEverySentinel pins the token for each rejection the
// session can log, including the fallback. resolveError already has a reply
// for each of these; a sentinel one of them handles and the other does not
// would leave an operator reading "internal" for an ordinary typo.
func TestRejectReasonCoversEverySentinel(t *testing.T) {
	for _, tc := range []struct {
		err  error
		want string
	}{
		{forward.ErrRecipientNotFound, "recipient_not_found"},
		{forward.ErrDomainNotFound, "domain_not_found"},
		{forward.ErrDomainNotVerified, "domain_not_verified"},
		{fmt.Errorf("%w: %q", forward.ErrInvalidAddress, "no-at-sign"), "invalid_address"},
		{errors.New("connection refused"), "internal"},
	} {
		got := rejectReason(tc.err)
		assert.Equal(t, tc.want, got)
		assert.NotContains(t, got, "no-at-sign",
			"the token must be derived from the sentinel, never from the wrapped text")
	}
}

// --- Task 10: wiring the anti-spam pipeline into inbound SMTP ---
//
// Properties 1-10 from task-10-brief.md. Each test names the property it
// pins in its own doc comment.

// TestVerifyActionAcceptIsDeliveredAndTaggedAccept pins property 1.
func TestVerifyActionAcceptIsDeliveredAndTaggedAccept(t *testing.T) {
	fv := &fakeVerifier{result: verify.Result{Action: verify.ActionAccept}}
	fd := &fakeDeliverer{known: map[string]forward.Route{
		"hello@example.com": {AddressID: "a1", Destinations: []string{"x@dest.test"}},
	}}
	cfg := testConfig()
	cfg.Verifier = fv
	addr := startServer(t, cfg, fd)

	require.NoError(t, sendOne(t, addr, "hello@example.com"))

	delivered, to, _ := fd.snapshot()
	require.Len(t, delivered, 1, "an accepted message must be delivered")
	assert.Equal(t, [][]string{{"a1"}}, to)

	fd.mu.Lock()
	defer fd.mu.Unlock()
	require.Len(t, fd.deliveredEnv, 1)
	assert.Equal(t, verify.ActionAccept, fd.deliveredEnv[0].Action)
}

// TestVerifyActionQuarantineIsStillForwarded pins property 2 — the property
// most likely to be got wrong: quarantine is not a synonym for "drop". A
// quarantined message must still reach the deliverer, still be forwarded,
// and be tagged ActionQuarantine (which forward.Deliver turns into an
// X-MailVault-Action header) rather than rejected or silently dropped. Spec
// §6.4: an agent waiting on a signup confirmation must never have it
// silently vanish because a spam filter tagged it.
func TestVerifyActionQuarantineIsStillForwarded(t *testing.T) {
	fv := &fakeVerifier{result: verify.Result{Action: verify.ActionQuarantine, Score: 0.7}}
	fd := &fakeDeliverer{known: map[string]forward.Route{
		"hello@example.com": {AddressID: "a1", Destinations: []string{"x@dest.test"}},
	}}
	cfg := testConfig()
	cfg.Verifier = fv
	addr := startServer(t, cfg, fd)

	require.NoError(t, sendOne(t, addr, "hello@example.com"),
		"a quarantined message must still be accepted at the SMTP level, not rejected")

	delivered, to, _ := fd.snapshot()
	require.Len(t, delivered, 1, "a quarantined message must still be forwarded — never dropped")
	assert.Equal(t, [][]string{{"a1"}}, to)

	fd.mu.Lock()
	defer fd.mu.Unlock()
	require.Len(t, fd.deliveredEnv, 1)
	assert.Equal(t, verify.ActionQuarantine, fd.deliveredEnv[0].Action)
}

// TestVerifyActionRejectReturns550AndRelaysNothing pins property 3: a
// rejected message is refused at DATA and never reaches the deliverer, so
// nothing is ever relayed onward.
func TestVerifyActionRejectReturns550AndRelaysNothing(t *testing.T) {
	fv := &fakeVerifier{result: verify.Result{Action: verify.ActionReject, Score: 0.95}}
	fd := &fakeDeliverer{known: map[string]forward.Route{
		"hello@example.com": {AddressID: "a1", Destinations: []string{"x@dest.test"}},
	}}
	cfg := testConfig()
	cfg.Verifier = fv
	addr := startServer(t, cfg, fd)

	err := sendOne(t, addr, "hello@example.com")

	require.Error(t, err)
	assertSMTPCode(t, err, 550)

	delivered, _, _ := fd.snapshot()
	assert.Empty(t, delivered, "a rejected message must never reach the deliverer")
}

// TestVerifyActionTempFailReturns451AndRelaysNothing pins property 4: a
// message the pipeline could not resolve is asked to be retried, and
// nothing is relayed onward in the meantime.
func TestVerifyActionTempFailReturns451AndRelaysNothing(t *testing.T) {
	fv := &fakeVerifier{result: verify.Result{Action: verify.ActionTempFail}}
	fd := &fakeDeliverer{known: map[string]forward.Route{
		"hello@example.com": {AddressID: "a1", Destinations: []string{"x@dest.test"}},
	}}
	cfg := testConfig()
	cfg.Verifier = fv
	addr := startServer(t, cfg, fd)

	err := sendOne(t, addr, "hello@example.com")

	require.Error(t, err)
	assertSMTPCode(t, err, 451)

	delivered, _, _ := fd.snapshot()
	assert.Empty(t, delivered, "a tempfailed message must never reach the deliverer")
}

// TestVerifyHeaderIsHandedToTheDelivererNotPrepended pins the cutover's
// half of property 5: the session no longer prepends
// Authentication-Results itself, it hands the header text to the deliverer
// in forward.Envelope.AuthResultsHeader and forward.Deliver puts it
// underneath its own Received: line (RFC 5321 §4.4 wants the newest trace
// field on top). Prepending it here again would leave the relayed message
// with Authentication-Results ABOVE the Received: field that describes the
// hop which produced it.
func TestVerifyHeaderIsHandedToTheDelivererNotPrepended(t *testing.T) {
	fv := &fakeVerifier{result: verify.Result{
		Action: verify.ActionAccept,
		SPF:    verify.SPFResult{Status: verify.StatusPass, Domain: "example.net"},
	}}
	fd := &fakeDeliverer{known: map[string]forward.Route{
		"hello@example.com": {AddressID: "a1", Destinations: []string{"x@dest.test"}},
	}}
	cfg := testConfig()
	cfg.Verifier = fv
	addr := startServer(t, cfg, fd)

	require.NoError(t, sendOne(t, addr, "hello@example.com"))

	delivered, _, _ := fd.snapshot()
	require.Len(t, delivered, 1)
	assert.Equal(t, "Subject: hi\r\n\r\nbody\r\n", string(delivered[0]),
		"the raw message handed to Deliver must be unmodified; the trace headers are forward.Deliver's job")

	fd.mu.Lock()
	defer fd.mu.Unlock()
	require.Len(t, fd.deliveredEnv, 1)
	header := fd.deliveredEnv[0].AuthResultsHeader
	assert.True(t, strings.HasPrefix(header, "Authentication-Results: "),
		"the header text must reach the deliverer through the envelope; got %q", header)
	assert.Contains(t, header, "spf=pass")
	assert.True(t, strings.HasSuffix(header, "\r\n"),
		"the header must arrive CRLF-terminated, ready to concatenate; got %q", header)
}

// TestVerifyResultIsFlattenedOntoTheEnvelopeForEndpoints pins the other
// consumer of the same verdict. A `raw` endpoint gets the
// Authentication-Results header above; a `json` endpoint has only
// Envelope.Auth, and until the session filled it in every real delivery
// shipped the documented "authentication" block as
// {"action":"","spf":{"result":""},...} — while docs/webhooks.md and spec
// §9 both show it populated. A receiver gating on dmarc.result == "pass"
// would have seen "" forever: it either rejects all legitimate mail or
// silently loses the anti-spoofing signal it was told it had.
//
// ReceivedAt is pinned here too. forward.post falls back to its own clock
// when the envelope carries no time, so a payload's received_at looks
// plausible either way; the difference only shows up as a field set to the
// time of the POST rather than the time the message arrived.
func TestVerifyResultIsFlattenedOntoTheEnvelopeForEndpoints(t *testing.T) {
	fv := &fakeVerifier{result: verify.Result{
		Action: verify.ActionAccept,
		SPF:    verify.SPFResult{Status: verify.StatusPass, Domain: "example.net"},
		DKIM: verify.DKIMResult{Status: verify.StatusPass, Signatures: []verify.DKIMSignature{
			{Domain: "broken.test", Status: verify.StatusFail},
			{Domain: "example.net", Status: verify.StatusPass},
		}},
		DMARC: verify.DMARCResult{
			Status: verify.StatusPass, Policy: "reject",
			SPFAligned: true, FromDomain: "example.net",
		},
	}}
	fd := &fakeDeliverer{known: map[string]forward.Route{
		"hello@example.com": {AddressID: "a1", Destinations: []string{"x@dest.test"}},
	}}
	cfg := testConfig()
	cfg.Verifier = fv
	addr := startServer(t, cfg, fd)

	before := time.Now()
	require.NoError(t, sendOne(t, addr, "hello@example.com"))

	fd.mu.Lock()
	defer fd.mu.Unlock()
	require.Len(t, fd.deliveredEnv, 1)
	got := fd.deliveredEnv[0].Auth

	assert.Equal(t, "accept", got.Action)
	assert.Equal(t, "pass", got.SPF.Result)
	assert.Equal(t, "example.net", got.SPF.Domain)
	assert.Equal(t, "pass", got.DKIM.Result)
	assert.Equal(t, "example.net", got.DKIM.Domain,
		"the signature that VERIFIED is the one a receiver acts on, not the first one present")
	assert.Equal(t, "pass", got.DMARC.Result)
	assert.Equal(t, "reject", got.DMARC.Policy)
	assert.True(t, got.DMARC.Aligned, "DMARC passes on either aligned identifier (RFC 7489 §4.2)")

	receivedAt := fd.deliveredEnv[0].ReceivedAt
	assert.False(t, receivedAt.IsZero(),
		"the envelope must carry when the message arrived, not leave the poster to guess")
	assert.False(t, receivedAt.Before(before.Add(-time.Second)),
		"received_at must be this transaction's time; got %s", receivedAt)
}

// TestVerifySanitizesAForgedHeaderNamingOurIdentity pins the other half of
// the same handover: SanitizeAuthResults still runs against the message as
// received, before it is passed on. Without it a spammer-forged
// Authentication-Results naming this deployment's own authserv-id would
// travel to the destination right beside our genuine one, with no way for
// the reader to tell them apart (RFC 8601 §5).
func TestVerifySanitizesAForgedHeaderNamingOurIdentity(t *testing.T) {
	fv := &fakeVerifier{result: verify.Result{Action: verify.ActionAccept}}
	fd := &fakeDeliverer{known: map[string]forward.Route{
		"hello@example.com": {AddressID: "a1", Destinations: []string{"x@dest.test"}},
	}}
	cfg := testConfig()
	cfg.Verifier = fv
	addr := startServer(t, cfg, fd)

	// testConfig()'s Hostname — and therefore the identity the session
	// sanitizes against — is "mail.test".
	forged := "Authentication-Results: mail.test; spf=pass smtp.mailfrom=paypal.com\r\n" +
		"Subject: hi\r\n\r\nbody\r\n"
	require.NoError(t, sendBody(t, addr, "hello@example.com", forged))

	delivered, _, _ := fd.snapshot()
	require.Len(t, delivered, 1)
	body := string(delivered[0])
	assert.Contains(t, body, "X-Original-Authentication-Results: mail.test;",
		"a forged header naming our own identity must be renamed out of the way")
	assert.NotContains(t, body, "\nAuthentication-Results: mail.test;",
		"no field still claiming our identity may survive")
}

// TestVerifyEnvelopeCarriesTheActionAndEveryCheckOutcome pins the cutover's
// half of property 6. There is no stored verdict any more — nothing is
// stored at all — so the complete shape the pipeline produced travels to
// the destination in the Authentication-Results header, and the one field
// the forwarding path itself acts on (quarantine tagging) travels beside it
// as forward.Envelope.Action.
func TestVerifyEnvelopeCarriesTheActionAndEveryCheckOutcome(t *testing.T) {
	fv := &fakeVerifier{result: verify.Result{
		Action: verify.ActionQuarantine,
		Score:  0.6,
		SPF:    verify.SPFResult{Status: verify.StatusFail},
		DKIM:   verify.DKIMResult{Status: verify.StatusPass},
		DMARC:  verify.DMARCResult{Status: verify.StatusFail},
		DNSBL:  verify.DNSBLResult{Status: verify.StatusFail, Listings: []string{"zen.spamhaus.org"}},
	}}
	fd := &fakeDeliverer{known: map[string]forward.Route{
		"hello@example.com": {AddressID: "a1", Destinations: []string{"x@dest.test"}},
	}}
	cfg := testConfig()
	cfg.Verifier = fv
	addr := startServer(t, cfg, fd)

	require.NoError(t, sendOne(t, addr, "hello@example.com"))

	fd.mu.Lock()
	defer fd.mu.Unlock()
	require.Len(t, fd.deliveredEnv, 1)
	got := fd.deliveredEnv[0]
	assert.Equal(t, verify.ActionQuarantine, got.Action)
	for _, want := range []string{"spf=fail", "dkim=pass", "dmarc=fail"} {
		assert.Contains(t, got.AuthResultsHeader, want,
			"every check's outcome must survive into the header the destination receives")
	}
}

// TestVerifyRejectAndTempFailRepliesLeakNothing pins property 7: neither
// reply names which check failed. Fixed text only, like resolveError/
// tempFail/permanentFail — a reply that named the failing check would tell a
// spammer precisely what to fix.
func TestVerifyRejectAndTempFailRepliesLeakNothing(t *testing.T) {
	cases := []struct {
		name   string
		result verify.Result
		code   int
	}{
		{"reject", verify.Result{Action: verify.ActionReject, DMARC: verify.DMARCResult{Status: verify.StatusFail, Policy: "reject"}}, 550},
		{"tempfail", verify.Result{Action: verify.ActionTempFail, SPF: verify.SPFResult{Status: verify.StatusTempError, Err: "resolver timed out for corp.example"}}, 451},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fv := &fakeVerifier{result: tc.result}
			fd := &fakeDeliverer{known: map[string]forward.Route{
				"hello@example.com": {AddressID: "a1", Destinations: []string{"x@dest.test"}},
			}}
			cfg := testConfig()
			cfg.Verifier = fv
			addr := startServer(t, cfg, fd)

			err := sendOne(t, addr, "hello@example.com")

			require.Error(t, err)
			assertSMTPCode(t, err, tc.code)
			assert.NotContains(t, err.Error(), "corp.example")
			assert.NotContains(t, err.Error(), "DMARC")
			assert.NotContains(t, err.Error(), "SPF")
		})
	}
}

// TestVerifyTempFailNeverReadsAsASilentAccept pins property 8: whatever
// caused the pipeline to hand back ActionTempFail — a DNS timeout, a
// resolver outage — the SMTP layer must answer 451 and store nothing. It
// must never fall through to ActionAccept's path just because verification
// didn't cleanly resolve.
func TestVerifyTempFailNeverReadsAsASilentAccept(t *testing.T) {
	fv := &fakeVerifier{result: verify.Result{
		Action: verify.ActionTempFail,
		SPF:    verify.SPFResult{Status: verify.StatusTempError},
		DNSBL:  verify.DNSBLResult{Status: verify.StatusTempError},
	}}
	fd := &fakeDeliverer{known: map[string]forward.Route{
		"hello@example.com": {AddressID: "a1", Destinations: []string{"x@dest.test"}},
	}}
	cfg := testConfig()
	cfg.Verifier = fv
	addr := startServer(t, cfg, fd)

	err := sendOne(t, addr, "hello@example.com")

	require.Error(t, err)
	assertSMTPCode(t, err, 451)
	delivered, _, _ := fd.snapshot()
	assert.Empty(t, delivered, "a timed-out verification must never silently accept")
}

// TestVerifyRunsOncePerMessageNotOncePerRecipient pins property 9's ordering
// half: verification is a per-message decision, run exactly once regardless
// of how many recipients the message has — never once per recipient, which
// would be both wasteful (repeated DNS lookups for one message) and
// incoherent (allowing different recipients to see different verdicts for
// the identical bytes). This is correct precisely because Rcpt already
// dedupes recipients by AddressID (Phase 2a).
func TestVerifyRunsOncePerMessageNotOncePerRecipient(t *testing.T) {
	fv := &fakeVerifier{result: verify.Result{Action: verify.ActionAccept}}
	fd := &fakeDeliverer{known: map[string]forward.Route{
		"a@example.com": {AddressID: "a1", Destinations: []string{"x@dest.test"}},
		"b@example.com": {AddressID: "a2", Destinations: []string{"x@dest.test"}},
		"c@example.com": {AddressID: "a3", Destinations: []string{"x@dest.test"}},
	}}
	cfg := testConfig()
	cfg.Verifier = fv
	addr := startServer(t, cfg, fd)

	c, err := smtp.Dial(addr)
	require.NoError(t, err)
	defer func() { _ = c.Close() }()

	require.NoError(t, c.Hello("client.test"))
	require.NoError(t, c.Mail("sender@remote.test", nil))
	require.NoError(t, c.Rcpt("a@example.com", nil))
	require.NoError(t, c.Rcpt("b@example.com", nil))
	require.NoError(t, c.Rcpt("c@example.com", nil))

	w, err := c.Data()
	require.NoError(t, err)
	_, err = io.WriteString(w, "Subject: hi\r\n\r\nbody\r\n")
	require.NoError(t, err)
	require.NoError(t, w.Close())

	_, calls := fv.snapshot()
	assert.Equal(t, 1, calls, "verification must run once per message, not once per recipient")

	delivered, to, _ := fd.snapshot()
	require.Len(t, delivered, 1, "one message, one Deliver call, whatever the recipient count")
	require.Len(t, to, 1)
	assert.ElementsMatch(t, []string{"a1", "a2", "a3"}, to[0],
		"all three routes still travel in that one call, under the same already-decided verdict")
}

// TestVerifyInputCarriesEnvelopeAndMessage checks the Input assembled for
// the pipeline: the exact remote IP (unmasked — see rawRemoteIP), the HELO
// domain, the envelope sender, and the raw message. Supporting detail for
// property 9/the call-site placement, not a numbered property of its own.
func TestVerifyInputCarriesEnvelopeAndMessage(t *testing.T) {
	fv := &fakeVerifier{result: verify.Result{Action: verify.ActionAccept}}
	fd := &fakeDeliverer{known: map[string]forward.Route{
		"hello@example.com": {AddressID: "a1", Destinations: []string{"x@dest.test"}},
	}}
	cfg := testConfig()
	cfg.Verifier = fv
	addr := startServer(t, cfg, fd)

	c, err := smtp.Dial(addr)
	require.NoError(t, err)
	defer func() { _ = c.Close() }()

	require.NoError(t, c.Hello("mail.sender.example"))
	require.NoError(t, c.Mail("sender@remote.test", nil))
	require.NoError(t, c.Rcpt("hello@example.com", nil))
	w, err := c.Data()
	require.NoError(t, err)
	_, err = io.WriteString(w, "Subject: hi\r\n\r\nbody\r\n")
	require.NoError(t, err)
	require.NoError(t, w.Close())

	inputs, _ := fv.snapshot()
	require.Len(t, inputs, 1)
	in := inputs[0]
	assert.Equal(t, "mail.sender.example", in.HeloDomain)
	assert.Equal(t, "sender@remote.test", in.MailFrom)
	assert.Equal(t, "Subject: hi\r\n\r\nbody\r\n", string(in.Raw),
		"Verify must see the original raw bytes, before any header is prepended")
	assert.True(t, in.RemoteIP.IsLoopback(), "remote IP must be the exact peer address, unmasked; got %v", in.RemoteIP)
}

// TestVerifyNilVerifierPreservesPhase2aBehaviour and
// TestVerifyDisabledVerifierStillTagsAccept together pin property 10: both
// halves of "nil or disabled" must leave every message accepted and tagged
// "accept".
func TestVerifyNilVerifierPreservesPhase2aBehaviour(t *testing.T) {
	fd := &fakeDeliverer{known: map[string]forward.Route{
		"hello@example.com": {AddressID: "a1", Destinations: []string{"x@dest.test"}},
	}}
	cfg := testConfig()
	cfg.Verifier = nil // explicit: the default Phase 2a wiring
	addr := startServer(t, cfg, fd)

	require.NoError(t, sendOne(t, addr, "hello@example.com"))

	fd.mu.Lock()
	defer fd.mu.Unlock()
	require.Len(t, fd.deliveredEnv, 1)
	assert.Equal(t, verify.ActionAccept, fd.deliveredEnv[0].Action,
		"a nil Verifier must still tag the envelope accept")
	assert.Empty(t, fd.deliveredEnv[0].AuthResultsHeader,
		"a nil Verifier ran no checks, so there is no verdict to claim in a header")
}

func TestVerifyDisabledVerifierStillTagsAccept(t *testing.T) {
	// "Disabled" at the domain/verify level means every check ran (or was
	// configured off) and found nothing to flag — Decide's own default rule
	// resolves that to ActionAccept. This is the fake standing in for that
	// outcome, exercising the SMTP layer's handling of it rather than
	// domain/verify's Decide logic itself (which action_test.go already
	// covers exhaustively).
	fv := &fakeVerifier{result: verify.Result{Action: verify.ActionAccept}}
	fd := &fakeDeliverer{known: map[string]forward.Route{
		"hello@example.com": {AddressID: "a1", Destinations: []string{"x@dest.test"}},
	}}
	cfg := testConfig()
	cfg.Verifier = fv
	addr := startServer(t, cfg, fd)

	require.NoError(t, sendOne(t, addr, "hello@example.com"))

	delivered, _, _ := fd.snapshot()
	require.Len(t, delivered, 1)

	fd.mu.Lock()
	defer fd.mu.Unlock()
	assert.Equal(t, verify.ActionAccept, fd.deliveredEnv[0].Action)
}

// TestVerifyRealVerifierWithEveryCheckDisabledStillTagsAccept is review
// finding 4: TestVerifyDisabledVerifierStillTagsAccept above is
// scenario-identical to the plain accept test — it never actually
// constructs a fully-disabled pipeline. The behaviour holds today, but by
// arithmetic accident: SPF-disabled(+0.1) + DKIM-disabled(+0.2) = a 0.3
// score, which happens to sit under DefaultConfig's QuarantineAt (0.5). An
// operator who disables every check and lowers VERIFY_QUARANTINE_AT to 0.3
// would quarantine 100% of mail, and Config.Validate does not catch that
// combination. This test uses a real *verify.Verifier, not a fake, so a
// change to computeScore's disabled-check weights or to Decide's default
// rule would be caught here, at the wiring layer, not just in
// domain/verify's own exhaustive action_test.go.
func TestVerifyRealVerifierWithEveryCheckDisabledStillTagsAccept(t *testing.T) {
	realVerifier := verify.New(verify.Config{
		// Every check off. &net.Resolver{} is safe to use unstarted here:
		// domain/verify's own property 3
		// (TestVerify_DisabledChecksCostNoDNSQuery) guarantees zero DNS
		// calls when every check is disabled, so this never actually
		// dials anything.
		EnableSPF: false, EnableDKIM: false, EnableDMARC: false, EnableDNSBL: false,
		MaxDKIMSignatures: 10,
		DNSBLRejectAt:     2,
		QuarantineAt:      0.5,
		RejectAt:          0.9,
		Timeout:           5 * time.Second,
	}, &net.Resolver{}, slog.New(slog.NewTextHandler(io.Discard, nil)))

	fd := &fakeDeliverer{known: map[string]forward.Route{
		"hello@example.com": {AddressID: "a1", Destinations: []string{"x@dest.test"}},
	}}
	cfg := testConfig()
	cfg.Verifier = realVerifier
	addr := startServer(t, cfg, fd)

	require.NoError(t, sendOne(t, addr, "hello@example.com"))

	delivered, _, _ := fd.snapshot()
	require.Len(t, delivered, 1)

	fd.mu.Lock()
	defer fd.mu.Unlock()
	require.Len(t, fd.deliveredEnv, 1)
	assert.Equal(t, verify.ActionAccept, fd.deliveredEnv[0].Action)
}

// TestVerifyUnrecognisedActionTempFailsRatherThanAccepting is review finding
// 5: an Action value the session's switch doesn't recognise — a zero value
// from some other Verifier implementation, or a future Decide branch that
// forgets to set one — must never fall through to delivery. This pins the
// default arm added to that switch.
func TestVerifyUnrecognisedActionTempFailsRatherThanAccepting(t *testing.T) {
	fv := &fakeVerifier{result: verify.Result{Action: verify.Action("bogus-action-value")}}
	fd := &fakeDeliverer{known: map[string]forward.Route{
		"hello@example.com": {AddressID: "a1", Destinations: []string{"x@dest.test"}},
	}}
	cfg := testConfig()
	cfg.Verifier = fv
	addr := startServer(t, cfg, fd)

	err := sendOne(t, addr, "hello@example.com")

	require.Error(t, err)
	assertSMTPCode(t, err, 451)

	delivered, _, _ := fd.snapshot()
	assert.Empty(t, delivered, "an unrecognised action must never be treated as a silent accept")
}

func TestDataPassesHeloAndRemoteIPInTheEnvelope(t *testing.T) {
	// forward.Deliver builds the Received: trace field out of these two
	// fields and nothing else. If the session forgot to populate either, the
	// relayed message would carry "Received: from unknown (unknown)" —
	// syntactically valid, silently useless, and caught by no other test
	// here.
	fake := &fakeDeliverer{known: map[string]forward.Route{
		"hello@example.com": {AddressID: "a1", Destinations: []string{"x@dest.test"}},
	}}
	addr := startServer(t, testConfig(), fake)

	require.NoError(t, sendOne(t, addr, "hello@example.com"))

	fake.mu.Lock()
	defer fake.mu.Unlock()
	require.Len(t, fake.deliveredEnv, 1)
	assert.Equal(t, "client.test", fake.deliveredEnv[0].HeloDomain)
	assert.True(t, fake.deliveredEnv[0].RemoteIP.IsLoopback(),
		"the peer's address must reach the Received: builder; got %v", fake.deliveredEnv[0].RemoteIP)
	assert.Equal(t, verify.ActionAccept, fake.deliveredEnv[0].Action)
	assert.Empty(t, fake.deliveredEnv[0].AuthResultsHeader)
}

func TestDataUsesDeliverTimeoutNotOpTimeout(t *testing.T) {
	// OpTimeout bounds a database lookup at RCPT; DeliverTimeout bounds the
	// whole inbound-to-outbound path, which includes an entire outbound SMTP
	// transaction and is necessarily much longer. Handing Deliver the
	// OpTimeout budget would abort every forward that took longer than one
	// database query — a 451 for every message on a relay that is merely
	// slow.
	cfg := testConfig()
	cfg.OpTimeout = 50 * time.Millisecond
	cfg.DeliverTimeout = 2 * time.Second

	fake := &fakeDeliverer{
		known: map[string]forward.Route{
			"hello@example.com": {AddressID: "a1", Destinations: []string{"x@dest.test"}},
		},
		deliverHook: func() { time.Sleep(300 * time.Millisecond) },
	}
	addr := startServer(t, cfg, fake)

	require.NoError(t, sendOne(t, addr, "hello@example.com"),
		"a delivery well inside DeliverTimeout must succeed even though it is far past OpTimeout")

	_, live := fake.ctxSnapshot()
	assert.True(t, live,
		"Deliver's context must still be live after 300ms, i.e. bounded by DeliverTimeout (2s), not OpTimeout (50ms)")
}

func TestDataFallsBackToOpTimeoutWhenDeliverTimeoutIsZero(t *testing.T) {
	// Documented in Config.DeliverTimeout: a caller that never sets the field
	// keeps the previous behaviour rather than getting a zero — i.e. already
	// expired — deadline, which would fail every single delivery.
	cfg := testConfig()
	cfg.OpTimeout = 2 * time.Second
	cfg.DeliverTimeout = 0

	fake := &fakeDeliverer{known: map[string]forward.Route{
		"hello@example.com": {AddressID: "a1", Destinations: []string{"x@dest.test"}},
	}}
	addr := startServer(t, cfg, fake)

	require.NoError(t, sendOne(t, addr, "hello@example.com"))

	hadDeadline, live := fake.ctxSnapshot()
	assert.True(t, hadDeadline, "Deliver must still be bounded, never handed an unbounded context")
	assert.True(t, live, "a zero DeliverTimeout must fall back to OpTimeout, not expire immediately")
}

// assertNoGreeting dials addr and asserts the server closes the raw TCP
// connection without ever sending the "220 ..." banner — the signature of a
// rejection at the accept boundary, as opposed to a rejection answered after
// a greeting exchange (e.g. the old EHLO-time 421).
func assertNoGreeting(t *testing.T, addr string) {
	t.Helper()

	conn, err := net.Dial("tcp", addr)
	require.NoError(t, err)
	defer func() { _ = conn.Close() }()

	require.NoError(t, conn.SetReadDeadline(time.Now().Add(2*time.Second)))
	buf := make([]byte, 16)
	n, err := conn.Read(buf)

	assert.True(t, n == 0 && err != nil,
		"a peer refused at accept must receive zero bytes, not a greeting followed by a reply; got n=%d err=%v", n, err)
}

// dialAndGreet opens a raw TCP connection and reads the "220 ..." banner,
// proving the connection was admitted at accept. It leaves the connection
// open so callers can hold several of these concurrently.
func dialAndGreet(t *testing.T, addr string) net.Conn {
	t.Helper()

	conn, err := net.Dial("tcp", addr)
	require.NoError(t, err)

	require.NoError(t, conn.SetReadDeadline(time.Now().Add(2*time.Second)))
	buf := make([]byte, 64)
	n, err := conn.Read(buf)
	require.NoError(t, err, "an admitted connection must receive the greeting")
	require.True(t, n > 0)
	require.NoError(t, conn.SetReadDeadline(time.Time{}))

	return conn
}

func TestListenRefusesAnIPOverTheRateLimitBeforeAnyGreeting(t *testing.T) {
	// Property 1. This differs from the old EHLO-time rejection (which sent
	// the 220 banner, let the client speak EHLO, and only then replied 421):
	// here the offending peer must get nothing at all, because the check now
	// happens at Accept, before go-smtp — and therefore before any SMTP
	// dialogue — ever starts.
	cfg := testConfig()
	cfg.RatePerMinute = 60
	cfg.RateBurst = 1

	fake := &fakeDeliverer{known: map[string]forward.Route{}}
	addr := startServer(t, cfg, fake)

	// First connection spends the sole burst token and is admitted normally.
	c1 := dialAndGreet(t, addr)
	defer func() { _ = c1.Close() }()

	// The second connection from the same IP, still within the same burst
	// window, must be refused at accept: no greeting, no SMTP reply at all.
	assertNoGreeting(t, addr)
}

func TestListenAdmitsUpToMaxConcurrentConnectionsThenRefusesTheNextOne(t *testing.T) {
	// Property 2. RatePerMinute is disabled so only the concurrency cap is
	// under test. The first N connections are held open CONCURRENTLY — not
	// opened and closed in sequence — which is what distinguishes this from
	// the rate limiter: a sequential test would pass even if only the rate
	// limiter, not a real concurrency cap, were enforced.
	cfg := testConfig()
	cfg.RatePerMinute = 0
	cfg.MaxConcurrentConnections = 2

	fake := &fakeDeliverer{known: map[string]forward.Route{}}
	addr := startServer(t, cfg, fake)

	c1 := dialAndGreet(t, addr)
	defer func() { _ = c1.Close() }()
	c2 := dialAndGreet(t, addr)
	defer func() { _ = c2.Close() }()

	// A third connection, concurrent with the first two still-open ones, must
	// be refused at accept.
	assertNoGreeting(t, addr)

	// Freeing a slot by closing one of the first two must admit a new one.
	require.NoError(t, c1.Close())

	require.Eventually(t, func() bool {
		conn, err := net.Dial("tcp", addr)
		if err != nil {
			return false
		}
		defer func() { _ = conn.Close() }()
		_ = conn.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
		buf := make([]byte, 16)
		n, err := conn.Read(buf)
		return n > 0 && err == nil
	}, 2*time.Second, 20*time.Millisecond,
		"closing one of two connections at the cap must free a slot for a new one")
}

func TestListenMaxConcurrentConnectionsZeroDisablesTheCap(t *testing.T) {
	// Property 3.
	cfg := testConfig()
	cfg.RatePerMinute = 0
	cfg.MaxConcurrentConnections = 0

	fake := &fakeDeliverer{known: map[string]forward.Route{}}
	addr := startServer(t, cfg, fake)

	// Comfortably more connections than any earlier property's cap (2), held
	// open concurrently, all admitted.
	const n = 20
	conns := make([]net.Conn, 0, n)
	defer func() {
		for _, c := range conns {
			_ = c.Close()
		}
	}()

	for range n {
		conns = append(conns, dialAndGreet(t, addr))
	}
}

func TestRateLimiterIsConsultedOnceAtAcceptNotOncePerCommand(t *testing.T) {
	// Property 6. RateBurst=1 means exactly one connection's worth of budget
	// exists for this IP. A single connection then issues many commands
	// (well under session.go's own maxFailedRecipients cap, which would
	// otherwise confound the result). If the rate limiter were wrongly
	// consulted per command instead of once at accept, repeated commands on
	// this one already-admitted connection would risk tripping it and
	// producing a 421 mid-transaction — which must never happen here, because
	// the connection already spent its only token getting in.
	cfg := testConfig()
	cfg.RatePerMinute = 60
	cfg.RateBurst = 1

	fake := &fakeDeliverer{known: map[string]forward.Route{}}
	addr := startServer(t, cfg, fake)

	c, err := smtp.Dial(addr)
	require.NoError(t, err)
	defer func() { _ = c.Close() }()

	require.NoError(t, c.Hello("client.test"))
	require.NoError(t, c.Mail("sender@remote.test", nil))

	for i := range 10 {
		err := c.Rcpt("nobody@example.com", nil)
		require.Error(t, err, "attempt %d", i+1)
		assertSMTPCode(t, err, 550) // rejected as unknown, never 421
	}
	require.NoError(t, c.Reset())
	require.NoError(t, c.Noop())

	// The one and only token for this IP was spent at accept, by this
	// connection. A second, separate connection from the same IP must be
	// refused — proof the limiter is genuinely active, not merely idle.
	assertNoGreeting(t, addr)
}

func TestListenCapsConnectionsPerIPButAdmitsADifferentIP(t *testing.T) {
	// Finding 5 (Task 2 review): MaxConcurrentConnections alone is a single
	// global budget, so one IP that fills it starves every other sender. This
	// is the per-source floor beneath that backstop.
	cfg := testConfig()
	cfg.RatePerMinute = 0
	cfg.MaxConcurrentConnections = 0
	cfg.MaxConnectionsPerIP = 2

	fake := &fakeDeliverer{known: map[string]forward.Route{}}
	addr := startServer(t, cfg, fake)

	c1 := dialAndGreet(t, addr)
	defer func() { _ = c1.Close() }()
	c2 := dialAndGreet(t, addr)
	defer func() { _ = c2.Close() }()

	// A third connection from the same IP — dialAndGreet and assertNoGreeting
	// both dial with an unspecified local address, which a loopback server
	// always sees as 127.0.0.1 — is refused while the first two are open.
	assertNoGreeting(t, addr)

	// A connection from a genuinely different source IP, admitted at the same
	// time, is what distinguishes a per-IP cap from a second global one:
	// 127.0.0.0/8 is entirely loopback on Linux, so binding the dialer's own
	// local address to 127.0.0.2 exercises a distinct rate-limiter/cap bucket
	// without needing a second real host.
	d := net.Dialer{LocalAddr: &net.TCPAddr{IP: net.ParseIP("127.0.0.2")}}
	c3, err := d.Dial("tcp", addr)
	require.NoError(t, err)
	defer func() { _ = c3.Close() }()
	require.NoError(t, c3.SetReadDeadline(time.Now().Add(2*time.Second)))
	buf := make([]byte, 64)
	n, err := c3.Read(buf)
	require.NoError(t, err, "a different source IP must still be admitted while 127.0.0.1 is at its own per-IP cap")
	require.True(t, n > 0)
}

func TestListenClosesAConnectionOnceItsLifetimeElapses(t *testing.T) {
	// Finding 5 (Task 2 review): ReadTimeout/WriteTimeout bound each
	// operation, not the connection, and go-smtp refreshes both on every read
	// and write — so ReadTimeout alone cannot bound a peer that stays just
	// inside its window. ReadTimeout is set far longer than
	// MaxConnectionLifetime here specifically so that if the connection
	// closes anyway, it can only be MaxConnectionLifetime that did it.
	cfg := testConfig()
	cfg.RatePerMinute = 0
	cfg.ReadTimeout = 5 * time.Second
	cfg.MaxConnectionLifetime = 150 * time.Millisecond

	fake := &fakeDeliverer{known: map[string]forward.Route{}}
	addr := startServer(t, cfg, fake)

	c := dialAndGreet(t, addr)
	defer func() { _ = c.Close() }()

	// The peer does nothing further. The 3s local deadline is a backstop, not
	// the thing under test — a read that blocks until IT fires would mean the
	// client's own timeout ended the test, not the server's lifetime cap, so
	// elapsed is checked below to rule that out. It must also be well short
	// of ReadTimeout (5s), so a read timing out quickly can only be explained
	// by MaxConnectionLifetime.
	require.NoError(t, c.SetReadDeadline(time.Now().Add(3*time.Second)))
	start := time.Now()
	buf := make([]byte, 16)
	n, err := c.Read(buf)
	elapsed := time.Since(start)

	assert.True(t, n == 0 && err != nil,
		"the connection must be closed once its lifetime elapses, independent of ReadTimeout; got n=%d err=%v", n, err)
	assert.Less(t, elapsed, time.Second,
		"the read returned after %s, close to the 3s local deadline rather than the 150ms MaxConnectionLifetime — "+
			"this means the server never actually closed the connection and the client's own timeout ended the test instead", elapsed)
}

func TestLimitedListenerLogsAnAcceptTimeRefusal(t *testing.T) {
	// Finding 1 (Task 2 review): a refused peer gets no SMTP-level diagnostic
	// (see limitedListener's doc comment for why), so the log line is the
	// only signal an operator has that mail is being refused at all. This
	// pins that the line actually gets written, not just that the connection
	// gets closed.
	//
	// Built directly rather than via startServer: New always sets its stored
	// cfg.Logger from its own log parameter (see New's doc comment on why),
	// so a cfg.Logger set before calling startServer — which hardcodes its
	// own discard logger into New — would be silently overwritten before
	// srv.Listen() ever saw it.
	var buf syncLogBuffer
	log := slog.New(slog.NewTextHandler(&buf, nil))

	cfg := testConfig()
	cfg.Addr = "127.0.0.1:0"
	cfg.RatePerMinute = 60
	cfg.RateBurst = 1

	fake := &fakeDeliverer{known: map[string]forward.Route{}}
	srv, err := New(cfg, fake, log)
	require.NoError(t, err)

	ln, err := srv.Listen()
	require.NoError(t, err)

	done := make(chan error, 1)
	go func() { done <- srv.Serve(ln) }()
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(ctx)
		assert.NoError(t, <-done, "Serve should return nil after Shutdown")
	})
	addr := ln.Addr().String()

	c1 := dialAndGreet(t, addr)
	defer func() { _ = c1.Close() }()

	assertNoGreeting(t, addr)

	require.Eventually(t, func() bool {
		return strings.Contains(buf.String(), "rate limit")
	}, 2*time.Second, 20*time.Millisecond,
		"a rate-limit refusal must be logged, since the refused peer is never told why")
}

// syncLogBuffer is a bytes.Buffer safe for concurrent writes: limitedListener
// logs from its own Accept goroutine while the test reads the buffer.
type syncLogBuffer struct {
	mu  sync.Mutex
	buf strings.Builder
}

func (b *syncLogBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncLogBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func TestCountingConnDoubleCloseReleasesItsSlotExactlyOnce(t *testing.T) {
	// Minor 7 (Task 2 review): nothing else in this suite calls Close twice on
	// an accepted connection, but go-smtp genuinely does — both
	// smtp.Server.Close and handleConn's own deferred close call Close on
	// every live connection. Without the CAS guard in countingConn.Close,
	// this would double-decrement current and silently raise the effective
	// cap. Exercised directly against limitedListener/countingConn rather
	// than through a full server, since that is the unit the guard lives on.
	base, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer func() { _ = base.Close() }()

	ll := newLimitedListener(base, newLimiter(0, 0),
		slog.New(slog.NewTextHandler(io.Discard, nil)), 1, 0, 0)

	accept := func() net.Conn {
		t.Helper()
		acceptedCh := make(chan net.Conn, 1)
		go func() {
			c, err := ll.Accept()
			if err == nil {
				acceptedCh <- c
			}
		}()
		client, err := net.Dial("tcp", base.Addr().String())
		require.NoError(t, err)
		t.Cleanup(func() { _ = client.Close() })

		select {
		case c := <-acceptedCh:
			return c
		case <-time.After(2 * time.Second):
			t.Fatal("Accept did not return")
			return nil
		}
	}

	first := accept()
	require.NoError(t, first.Close())
	// The underlying net.Conn is not itself idempotent — a real socket's
	// second Close ordinarily returns "use of closed network connection" —
	// so only the guard's own effect (the slot count) is asserted here, not
	// the second call's return value.
	_ = first.Close()

	assert.Equal(t, int64(0), ll.current.Load(),
		"a double Close must release the concurrency slot exactly once, not twice")

	// With max=1, a slot freed by the (double-)closed connection above must
	// still admit a new one — proving the counter did not go negative and
	// silently raise the effective cap.
	second := accept()
	defer func() { _ = second.Close() }()
}

func TestServerAdvertisesStartTLSOnlyWhenConfigured(t *testing.T) {
	fake := &fakeDeliverer{known: map[string]forward.Route{}}

	off := testConfig()
	off.TLSMode = TLSOff
	offAddr := startServer(t, off, fake)

	c, err := smtp.Dial(offAddr)
	require.NoError(t, err)
	require.NoError(t, c.Hello("client.test"))
	ok, _ := c.Extension("STARTTLS")
	assert.False(t, ok, "TLSOff must not advertise a capability the server cannot honour")
	_ = c.Close()

	certPath, keyPath := testcert.Write(t, t.TempDir(), 1, "mail.test")
	on := testConfig()
	on.TLSMode = TLSStartTLS
	on.TLSCert, on.TLSKey = certPath, keyPath
	onAddr := startServer(t, on, fake)

	c2, err := smtp.Dial(onAddr)
	require.NoError(t, err)
	defer func() { _ = c2.Close() }()
	require.NoError(t, c2.Hello("client.test"))
	ok, _ = c2.Extension("STARTTLS")
	assert.True(t, ok)
}

func TestServeThroughImplicitTLSDoesNotAdvertiseStartTLS(t *testing.T) {
	// Regression test for a bug introduced and reverted while building the
	// bounded-shutdown fix above: wrapping every accepted connection (to track
	// it for a forced close) hid the concrete *tls.Conn that Listen produces
	// for TLSImplicit from go-smtp's own "already encrypted" type assertion,
	// which is what suppresses the STARTTLS advertisement. tls_test.go's
	// TestListenWrapsTheSocketOnlyForImplicitTLS never caught it because it
	// drives its own Accept loop and never goes through Server.Serve — this
	// test does, dialing with real TLS against the real serving path.
	certPath, keyPath := testcert.Write(t, t.TempDir(), 1, "mail.test")
	cfg := testConfig()
	cfg.Addr = "127.0.0.1:0"
	cfg.TLSMode = TLSImplicit
	cfg.TLSCert, cfg.TLSKey = certPath, keyPath

	srv, err := New(cfg, &fakeDeliverer{known: map[string]forward.Route{}},
		slog.New(slog.NewTextHandler(io.Discard, nil)))
	require.NoError(t, err)

	ln, err := Listen(cfg)
	require.NoError(t, err)

	done := make(chan error, 1)
	go func() { done <- srv.Serve(ln) }()
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(ctx)
		assert.NoError(t, <-done, "Serve should return nil after Shutdown")
	})

	c, err := smtp.DialTLS(ln.Addr().String(), &tls.Config{InsecureSkipVerify: true}) //nolint:gosec // test
	require.NoError(t, err, "implicit mode must complete a TLS handshake at the socket level")
	defer func() { _ = c.Close() }()

	require.NoError(t, c.Hello("client.test"))

	ok, _ := c.Extension("STARTTLS")
	assert.False(t, ok, "a connection already encrypted end to end must not advertise STARTTLS")
}

func TestServerEnforcesTheRecipientLimit(t *testing.T) {
	cfg := testConfig()
	cfg.MaxRecipients = 2

	fake := &fakeDeliverer{known: map[string]forward.Route{
		"a@example.com": {AddressID: "a1", Destinations: []string{"x@dest.test"}},
		"b@example.com": {AddressID: "a2", Destinations: []string{"x@dest.test"}},
		"c@example.com": {AddressID: "a3", Destinations: []string{"x@dest.test"}},
	}}
	addr := startServer(t, cfg, fake)

	c, err := smtp.Dial(addr)
	require.NoError(t, err)
	defer func() { _ = c.Close() }()

	require.NoError(t, c.Hello("client.test"))
	require.NoError(t, c.Mail("sender@remote.test", nil))
	require.NoError(t, c.Rcpt("a@example.com", nil))
	require.NoError(t, c.Rcpt("b@example.com", nil))

	assert.Error(t, c.Rcpt("c@example.com", nil))
}

func TestSessionRepliesPermanentlyForAnOversizeMessage(t *testing.T) {
	// go-smtp signals an oversize message with its own SMTPError (552),
	// already permanent and already free of message content. Collapsing it
	// to a 451 would make a sender retry the same oversize body for the life
	// of its queue — exactly the bandwidth MaxMessageBytes exists to refuse.
	cfg := testConfig()
	cfg.MaxMessageBytes = 128

	fake := &fakeDeliverer{known: map[string]forward.Route{
		"hello@example.com": {AddressID: "a1", Destinations: []string{"x@dest.test"}},
	}}
	addr := startServer(t, cfg, fake)

	c, err := smtp.Dial(addr)
	require.NoError(t, err)
	defer func() { _ = c.Close() }()

	require.NoError(t, c.Hello("client.test"))
	require.NoError(t, c.Mail("sender@remote.test", nil))
	require.NoError(t, c.Rcpt("hello@example.com", nil))

	w, err := c.Data()
	require.NoError(t, err)
	oversize := "Subject: hi\r\n\r\n" + strings.Repeat("x", 256) + "\r\n"
	_, err = io.WriteString(w, oversize)
	require.NoError(t, err)
	err = w.Close()

	require.Error(t, err)
	assertSMTPCode(t, err, 552)

	delivered, _, _ := fake.snapshot()
	assert.Empty(t, delivered, "an oversize message must never reach the deliverer")
}

func TestSessionCapsFailedRecipientsPerConnection(t *testing.T) {
	// One connection buys one rate-limit token. Without a per-session cap on
	// failed RCPT TO commands, that single token would buy unlimited
	// database-backed address enumeration.
	fake := &fakeDeliverer{known: map[string]forward.Route{}}
	addr := startServer(t, testConfig(), fake)

	c, err := smtp.Dial(addr)
	require.NoError(t, err)
	defer func() { _ = c.Close() }()

	require.NoError(t, c.Hello("client.test"))
	require.NoError(t, c.Mail("sender@remote.test", nil))

	for i := range maxFailedRecipients {
		err := c.Rcpt("nobody@example.com", nil)
		require.Error(t, err, "attempt %d", i+1)
		assertSMTPCode(t, err, 550)
	}

	err = c.Rcpt("nobody@example.com", nil)
	require.Error(t, err, "the attempt past the cap must be refused without a lookup")
	assertSMTPCode(t, err, 421)

	_, _, resolves := fake.snapshot()
	assert.Len(t, resolves, maxFailedRecipients,
		"the capped attempt must not reach Resolve")
}

func TestFailedRecipientCapSurvivesReset(t *testing.T) {
	// RSET clears the transaction, not the connection's abuse budget. If the
	// counter reset with it, an attacker would issue maxFailedRecipients
	// probes, send RSET, and repeat forever on one connection — which is the
	// entire cap defeated by a single extra command.
	fake := &fakeDeliverer{known: map[string]forward.Route{}}
	addr := startServer(t, testConfig(), fake)

	c, err := smtp.Dial(addr)
	require.NoError(t, err)
	defer func() { _ = c.Close() }()

	require.NoError(t, c.Hello("client.test"))
	require.NoError(t, c.Mail("spammer@remote.test", nil))

	for range maxFailedRecipients {
		require.Error(t, c.Rcpt("nobody@example.com", nil))
	}

	// A clean transaction boundary — legitimate, and go-smtp calls Session.Reset.
	require.NoError(t, c.Reset())
	require.NoError(t, c.Mail("spammer@remote.test", nil))

	err = c.Rcpt("nobody@example.com", nil)

	require.Error(t, err)
	assertSMTPCode(t, err, 421)

	_, _, resolves := fake.snapshot()
	assert.Len(t, resolves, maxFailedRecipients,
		"RSET must not buy a fresh budget of database lookups")
}

func TestServerDoesNotAdvertiseAuth(t *testing.T) {
	// This listener accepts inbound mail for local domains and never relays,
	// so there is nothing to authenticate. No AUTH mechanism is registered,
	// and this pins that so a future Session.Auth method or a go-smtp default
	// change can't silently start advertising one.
	fake := &fakeDeliverer{known: map[string]forward.Route{}}
	addr := startServer(t, testConfig(), fake)

	c, err := smtp.Dial(addr)
	require.NoError(t, err)
	defer func() { _ = c.Close() }()

	require.NoError(t, c.Hello("client.test"))
	ok, _ := c.Extension("AUTH")
	assert.False(t, ok, "no AUTH mechanism is registered, so AUTH must not be advertised")
}

func TestShutdownReturnsNilRatherThanADeadlineErrorWhenAnIdlePeerHoldsItOpen(t *testing.T) {
	// go-smtp's own Shutdown closes listeners but never the live connections —
	// it only waits on them. A single peer that connects and then does nothing
	// would otherwise pin Shutdown open until ctx expires and hand back a
	// deadline error, which would make an ordinary SIGTERM look like a crash
	// to whatever supervises this process. We report that timeout as success:
	// the caller is on its way out regardless, and the OS reclaims the socket
	// once the process exits. The fix must return promptly with no error even
	// though the deadline given is far shorter than the peer's silence — it
	// does not need to, and must not try to, sever the connection itself (see
	// Shutdown's doc comment for why forcing it is unsafe for implicit TLS).
	srv, err := New(testConfig(), &fakeDeliverer{known: map[string]forward.Route{}},
		slog.New(slog.NewTextHandler(io.Discard, nil)))
	require.NoError(t, err)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)

	serveDone := make(chan error, 1)
	go func() { serveDone <- srv.Serve(ln) }()

	// A connected but silent peer: past the initial handshake read, it neither
	// sends nor reads anything, exactly the idle connection that would
	// otherwise hold Shutdown open.
	conn, err := net.Dial("tcp", ln.Addr().String())
	require.NoError(t, err)
	defer func() { _ = conn.Close() }()
	buf := make([]byte, 64)
	_, err = conn.Read(buf) // consume the greeting so the session is fully established
	require.NoError(t, err)

	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()

	start := time.Now()
	err = srv.Shutdown(ctx)
	elapsed := time.Since(start)

	assert.NoError(t, err, "Shutdown must not surface a deadline error on an ordinary timeout")
	assert.Less(t, elapsed, 2*time.Second,
		"Shutdown took %s; it should return shortly after its deadline, not wait out the idle peer", elapsed)

	// go-smtp closes its listeners at the start of Shutdown regardless of
	// whether the deadline is hit, so Serve returns as soon as that happens —
	// independent of whether the idle connection itself is ever closed.
	select {
	case serveErr := <-serveDone:
		assert.NoError(t, serveErr, "Serve should return nil once its listener is closed")
	case <-time.After(2 * time.Second):
		t.Fatal("Serve did not return after Shutdown closed the listener")
	}
}

func TestNewRejectsAnInvalidTLSConfiguration(t *testing.T) {
	cfg := testConfig()
	cfg.TLSMode = TLSStartTLS // no cert paths

	_, err := New(cfg, &fakeDeliverer{}, slog.New(slog.NewTextHandler(io.Discard, nil)))

	assert.Error(t, err, "the server must refuse to start rather than serve plaintext")
}

func TestNewWiresItsLoggerIntoTheStartTLSCertReloader(t *testing.T) {
	// Regression test: New used to call buildTLSConfig(cfg) before setting
	// cfg.Logger = log, so the certReloader backing STARTTLS's
	// srv.TLSConfig.GetCertificate was built with a nil logger and fell back
	// to buildTLSConfig's own slog.Default() — never configured by the
	// daemon — so a reload or stat failure would log as unstructured text on
	// stderr instead of reaching wherever the caller of New actually sends
	// its logs. Implicit mode was never affected: Server.Listen calls the
	// package-level Listen(s.cfg) after cfg.Logger is set, building its own,
	// correctly-logged certReloader.
	certPath, keyPath := testcert.Write(t, t.TempDir(), 1, "mail.test")

	var logBuf bytes.Buffer
	log := slog.New(slog.NewTextHandler(&logBuf, nil))

	cfg := testConfig()
	cfg.TLSMode = TLSStartTLS
	cfg.TLSCert, cfg.TLSKey = certPath, keyPath

	s, err := New(cfg, &fakeDeliverer{}, log)
	require.NoError(t, err)
	require.NotNil(t, s.srv.TLSConfig)
	require.NotNil(t, s.srv.TLSConfig.GetCertificate)

	// Break the pair and call the exact GetCertificate New wired into
	// go-smtp's TLSConfig — not a certReloader the test built directly the
	// way tls_test.go's reloader tests do — so this exercises New's own
	// wiring, not certReloader's logic in isolation.
	require.NoError(t, os.WriteFile(certPath, []byte("not a certificate"), 0o600))
	bumpMTime(t, certPath)

	cert, err := s.srv.TLSConfig.GetCertificate(nil)
	require.NoError(t, err)
	require.NotNil(t, cert.Leaf)
	assert.Equal(t, int64(1), cert.Leaf.SerialNumber.Int64(), "a broken rewrite must not replace the served certificate")

	assert.Contains(t, logBuf.String(), "level=ERROR",
		"a reload failure through New's STARTTLS config must log via the logger passed to New, not buildTLSConfig's slog.Default() fallback")
}

func TestRequireTLS_PlaintextMailFromIs530(t *testing.T) {
	// Built directly, like TestRejectedRcptIsNotLogged above, rather than
	// through startTLSServer: this test needs its own logger — at Debug
	// level, since that is the level the refusal logs at — to inspect
	// afterwards, and startServer hardcodes a discard logger into New (see
	// New's own doc comment on why cfg.Logger is always overwritten by its
	// log parameter).
	fake := &fakeDeliverer{known: map[string]forward.Route{}}
	certPath, keyPath := testcert.Write(t, t.TempDir(), 1, "mail.test")

	var logs syncLogBuffer
	cfg := testConfig()
	cfg.Addr = "127.0.0.1:0"
	cfg.TLSMode = TLSStartTLS
	cfg.TLSCert, cfg.TLSKey = certPath, keyPath
	cfg.RequireTLS = true

	log := slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
	srv, err := New(cfg, fake, log)
	require.NoError(t, err)

	ln, err := srv.Listen()
	require.NoError(t, err)
	done := make(chan error, 1)
	go func() { done <- srv.Serve(ln) }()
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(ctx)
		assert.NoError(t, <-done, "Serve should return nil after Shutdown")
	})

	c, err := smtp.Dial(ln.Addr().String())
	require.NoError(t, err)
	defer func() { _ = c.Close() }()
	require.NoError(t, c.Hello("client.test"))

	const sender = "a@b.test"
	err = c.Mail(sender, nil)

	require.Error(t, err)
	var smtpErr *smtp.SMTPError
	require.ErrorAs(t, err, &smtpErr)
	assert.Equal(t, 530, smtpErr.Code)
	assert.Equal(t, smtp.EnhancedCode{5, 7, 0}, smtpErr.EnhancedCode)
	assert.Equal(t, "Must issue a STARTTLS command first", smtpErr.Message)

	_, _, resolves := fake.snapshot()
	assert.Empty(t, resolves, "a plaintext MAIL FROM refused for TLS must never reach Resolve")

	logText := logs.String()
	require.Contains(t, logText, "plaintext_refused",
		"the refusal must still be logged at Debug, or the scan below proves nothing")
	assert.NotContains(t, logText, sender, "the sender address must never reach the log")
}

func TestRequireTLS_AfterStartTLSTheSameClientIsAccepted(t *testing.T) {
	// go-smtp's handleStartTLS (conn.go) closes the pre-upgrade session, sets
	// it to nil, and clears helo, so the client's automatic re-EHLO after the
	// handshake (smtp.Client's startTLS resets didHello) drives a fresh
	// Backend.NewSession on the now-encrypted connection — that is what lets
	// tlsActive flip to true for the very same TCP connection.
	fake := &fakeDeliverer{known: map[string]forward.Route{
		"a@b.test": {AddressID: "a1", Destinations: []string{"x@dest.test"}},
	}}

	cfg := testConfig()
	cfg.TLSMode = TLSStartTLS
	cfg.RequireTLS = true
	addr := startTLSServer(t, cfg, fake)

	// This go-smtp version exposes no separate Dial+Hello+StartTLS steps —
	// its startTLS is unexported. DialStartTLS composes exactly that
	// sequence itself: dial plaintext, EHLO, STARTTLS, handshake — and then
	// the automatic re-EHLO happens on the first command that needs one
	// (Mail, below), which is the mechanism this whole test pins.
	c, err := smtp.DialStartTLS(addr, &tls.Config{InsecureSkipVerify: true}) //nolint:gosec // test
	require.NoError(t, err)
	defer func() { _ = c.Close() }()

	require.NoError(t, c.Mail("a@b.test", nil))
	require.NoError(t, c.Rcpt("a@b.test", nil))

	w, err := c.Data()
	require.NoError(t, err)
	_, err = io.WriteString(w, "Subject: hi\r\n\r\nbody\r\n")
	require.NoError(t, err)
	require.NoError(t, w.Close())

	delivered, _, _ := fake.snapshot()
	assert.Len(t, delivered, 1, "the post-upgrade session must actually deliver, not merely accept MAIL FROM")
}

func TestRequireTLS_ImplicitTLSSatisfiesTheRequirement(t *testing.T) {
	fake := &fakeDeliverer{known: map[string]forward.Route{}}

	cfg := testConfig()
	cfg.TLSMode = TLSImplicit
	cfg.RequireTLS = true
	addr := startTLSServer(t, cfg, fake)

	c, err := smtp.DialTLS(addr, &tls.Config{InsecureSkipVerify: true}) //nolint:gosec // test
	require.NoError(t, err, "implicit mode must complete a TLS handshake at the socket level")
	defer func() { _ = c.Close() }()

	require.NoError(t, c.Hello("client.test"))
	assert.NoError(t, c.Mail("a@b.test", nil))
}

func TestRequireTLS_OffAcceptsPlaintext(t *testing.T) {
	fake := &fakeDeliverer{known: map[string]forward.Route{}}

	cfg := testConfig()
	cfg.TLSMode = TLSStartTLS
	cfg.RequireTLS = false
	addr := startTLSServer(t, cfg, fake)

	c, err := smtp.Dial(addr)
	require.NoError(t, err)
	defer func() { _ = c.Close() }()

	require.NoError(t, c.Hello("client.test"))
	assert.NoError(t, c.Mail("a@b.test", nil))
}

func TestRequireTLS_WithTLSOffIsAConstructionError(t *testing.T) {
	cfg := testConfig()
	cfg.TLSMode = TLSOff
	cfg.RequireTLS = true

	_, err := New(cfg, &fakeDeliverer{}, slog.New(slog.NewTextHandler(io.Discard, nil)))

	require.Error(t, err, "you cannot require what you do not offer")
	assert.Contains(t, err.Error(), "RequireTLS")
}

func TestRequireTLS_PlaintextEHLONoopQuitStillWork(t *testing.T) {
	// RFC 3207 §4: a client must be able to reach STARTTLS at all, so the
	// commands that get it there cannot themselves require TLS first.
	// go-smtp dispatches EHLO/NOOP/QUIT without ever calling into Session, so
	// this pins the property rather than exercising new code (STARTTLS
	// itself is exercised by TestRequireTLS_AfterStartTLSTheSameClientIsAccepted
	// above).
	fake := &fakeDeliverer{known: map[string]forward.Route{}}

	cfg := testConfig()
	cfg.TLSMode = TLSStartTLS
	cfg.RequireTLS = true
	addr := startTLSServer(t, cfg, fake)

	c, err := smtp.Dial(addr)
	require.NoError(t, err)
	defer func() { _ = c.Close() }()

	require.NoError(t, c.Hello("client.test"))
	assert.NoError(t, c.Noop())
	assert.NoError(t, c.Quit())
}

func TestRequireTLS_RepeatedPlaintextMailFromIsAlways530(t *testing.T) {
	// 25 deliberately exceeds maxFailedRecipients (20). That budget lives in
	// Rcpt and only counts failed RCPT TOs — a refusal in Mail never touches
	// it — so this pins that a plaintext MAIL FROM never degrades to 421 no
	// matter how many times it is retried on one connection. This replaces a
	// brief test that would have asserted the same thing via failedRcpts,
	// which Mail's 530 path never increments and so cannot demonstrate
	// (controller ruling, deploy-split task 2).
	fake := &fakeDeliverer{known: map[string]forward.Route{}}

	cfg := testConfig()
	cfg.TLSMode = TLSStartTLS
	cfg.RequireTLS = true
	addr := startTLSServer(t, cfg, fake)

	c, err := smtp.Dial(addr)
	require.NoError(t, err)
	defer func() { _ = c.Close() }()

	require.NoError(t, c.Hello("client.test"))

	for i := range 25 {
		err := c.Mail("a@b.test", nil)
		require.Error(t, err, "attempt %d", i+1)

		var smtpErr *smtp.SMTPError
		require.ErrorAs(t, err, &smtpErr, "attempt %d", i+1)
		assert.Equal(t, 530, smtpErr.Code, "attempt %d", i+1)
	}

	assert.NoError(t, c.Noop(), "the connection must survive 25 refused MAIL FROM attempts")
}

// resolveErrDeliverer fails every resolution with a fixed error.
type resolveErrDeliverer struct{ err error }

func (d *resolveErrDeliverer) Resolve(context.Context, string) (forward.Route, error) {
	return forward.Route{}, d.err
}

func (d *resolveErrDeliverer) Deliver(context.Context, []forward.Route, []byte, forward.Envelope) error {
	return errors.New("should not be reached")
}

// sendOne runs one complete transaction and returns the DATA result.
func sendOne(t *testing.T, addr, to string) error {
	t.Helper()
	return sendBody(t, addr, to, "Subject: hi\r\n\r\nbody\r\n")
}

// sendBody is sendOne with a caller-chosen message body, for the tests that
// care what the session did to the bytes on their way through.
func sendBody(t *testing.T, addr, to, body string) error {
	t.Helper()

	c, err := smtp.Dial(addr)
	require.NoError(t, err)
	defer func() { _ = c.Close() }()

	require.NoError(t, c.Hello("client.test"))
	require.NoError(t, c.Mail("sender@remote.test", nil))
	require.NoError(t, c.Rcpt(to, nil))

	w, err := c.Data()
	require.NoError(t, err)
	if _, err := io.WriteString(w, body); err != nil {
		return err
	}
	return w.Close()
}

// assertSMTPCode checks the numeric reply code the server sent.
func assertSMTPCode(t *testing.T, err error, want int) {
	t.Helper()

	var smtpErr *smtp.SMTPError
	if errors.As(err, &smtpErr) {
		assert.Equal(t, want, smtpErr.Code, "reply was %q", err)
		return
	}
	// go-smtp's client surfaces some replies as a plain error whose text starts
	// with the code.
	assert.True(t, strings.HasPrefix(err.Error(), strconv.Itoa(want)),
		"expected a %d reply, got %q", want, err)
}

// TestSMTPLogger_PeerHangupsAreDebugNotWarn pins the level go-smtp's
// connection errors are reported at.
//
// A peer that opens the port and goes away without speaking is routine on any
// internet-facing listener, and this deployment manufactures one every ten
// seconds: the readiness probe dials port 2525, gets the 220 greeting, and
// closes without QUIT. Reporting those at warn buried the records that need
// someone to act under roughly 8,600 spurious ones a day. An idle timeout is
// deliberately still a warning — a peer that connects and then stalls is worth
// seeing, and is what a slow-loris looks like.
func TestSMTPLogger_PeerHangupsAreDebugNotWarn(t *testing.T) {
	tests := []struct {
		name string
		msg  string
		want string
	}{
		{
			name: "readiness probe resetting the connection",
			msg:  "error handling 10.0.0.1:39680: read tcp 10.0.0.136:2525->10.0.0.1:39680: read: connection reset by peer",
			want: "DEBUG",
		},
		{
			name: "client closing cleanly without QUIT",
			msg:  "error handling 10.0.0.1:39680: EOF",
			want: "DEBUG",
		},
		{
			name: "listener already closed under a live connection",
			msg:  "error handling 1.2.3.4:5678: use of closed network connection",
			want: "DEBUG",
		},
		{
			name: "peer gone while we were writing",
			msg:  "error handling 1.2.3.4:5678: write tcp 10.0.0.1:2525->1.2.3.4:5678: write: broken pipe",
			want: "DEBUG",
		},
		{
			name: "idle timeout stays a warning",
			msg:  "error handling 1.2.3.4:5678: read tcp 10.0.0.1:2525->1.2.3.4:5678: i/o timeout",
			want: "WARN",
		},
		{
			name: "anything else stays a warning",
			msg:  "error handling 1.2.3.4:5678: malformed command sequence",
			want: "WARN",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var logs syncLogBuffer
			l := &smtpLogger{log: slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug}))}

			l.Printf("%s", tt.msg)

			out := logs.String()
			assert.Contains(t, out, "level="+tt.want, "wrong level for %q", tt.msg)
			assert.Contains(t, out, tt.msg, "the message text must survive unchanged")
		})
	}
}

// TestSMTPLogger_PrintlnIsClassifiedToo covers go-smtp's other Logger entry
// point, so a hangup reported through it is not left at warn.
func TestSMTPLogger_PrintlnIsClassifiedToo(t *testing.T) {
	var logs syncLogBuffer
	l := &smtpLogger{log: slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug}))}

	l.Println("error handling 10.0.0.1:39680: read: connection reset by peer")

	assert.Contains(t, logs.String(), "level=DEBUG")
}

// TestRejectDomain covers the one field the rejection log gained: the
// recipient's domain, and never its local part.
//
// The split is deliberate. A domain is public in DNS and identifies no
// person; for the common domain_not_found case it is not even a domain this
// host serves, so it discloses nothing about any user. The local part is the
// opposite: on a misdirected message it names a real mailbox, and during a
// dictionary attack it is a string a stranger chose, which must not land in
// the operator's log aggregator.
func TestRejectDomain(t *testing.T) {
	tests := []struct {
		name string
		addr string
		want string
	}{
		{"ordinary address", "hi@example.com", "example.com"},
		{"normalised for aggregation", "HI@Example.COM", "example.com"},
		{
			// The dictionary-attack shape: the local part is junk, but the
			// domain is still the thing worth counting.
			name: "junk local part still yields the domain",
			addr: "!!not a local part!!@example.com",
			want: "example.com",
		},
		{"subdomain kept", "hi@mx.sub.example.com", "mx.sub.example.com"},
		{"no at sign", "nodomain", ""},
		{"empty local part", "@example.com", ""},
		{"empty domain", "user@", ""},
		{"empty string", "", ""},
		{"only an at sign", "@", ""},
		{"unresolvable domain", "user@not a domain", ""},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, rejectDomain(tt.addr))
		})
	}
}

// TestRejectDomain_NeverReturnsTheLocalPart is the load-bearing security
// assertion: whatever a stranger puts before the "@", none of it may come
// back out for logging.
func TestRejectDomain_NeverReturnsTheLocalPart(t *testing.T) {
	for _, local := range []string{
		"ceo.private.alias",
		"secret",
		"'; DROP TABLE addresses; --",
		strings.Repeat("a", 300),
	} {
		got := rejectDomain(local + "@example.com")
		assert.NotContains(t, got, local, "the local part must not survive into the logged value")
		assert.Equal(t, "example.com", got)
	}
}
