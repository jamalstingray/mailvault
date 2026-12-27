package smtpd

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/emersion/go-smtp"
	"github.com/mailvault/mailvault/domain/forward"
	"github.com/mailvault/mailvault/domain/verify"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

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
	// The first control. Rejecting here — before DATA — is what stops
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

// While who holds a domain is being settled its mail is delivered to nobody,
// and it must not be lost either: the sender is told to try again, with a
// code of its own so that a postmaster reading the queue can tell this from
// a fault on our side.
func TestSessionAsksTheSenderToRetryWhileADomainIsContested(t *testing.T) {
	addr := startServer(t, testConfig(), &resolveErrDeliverer{err: forward.ErrDomainContested})

	c, err := smtp.Dial(addr)
	require.NoError(t, err)
	defer func() { _ = c.Close() }()
	require.NoError(t, c.Hello("client.test"))
	require.NoError(t, c.Mail("sender@remote.test", nil))

	err = c.Rcpt("someone@example.com", nil)

	var reply *smtp.SMTPError
	require.ErrorAs(t, err, &reply)
	assert.Equal(t, 451, reply.Code)
	assert.Equal(t, smtp.EnhancedCode{4, 7, 1}, reply.EnhancedCode)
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

func (r *norelay) Send(context.Context, string, []string, string, []byte) ([]forward.Outcome, error) {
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
		{forward.ErrDomainContested, "domain_contested"},
		{fmt.Errorf("%w: %q", forward.ErrInvalidAddress, "no-at-sign"), "invalid_address"},
		// Not "internal": an address whose endpoint is still pending, or
		// whose inbox was deleted, is its owner's to fix, and an operator
		// who reads "internal" goes looking at the database instead.
		{forward.ErrNoLiveSink, "no_live_sink"},
		{errors.New("connection refused"), "internal"},
	} {
		got := rejectReason(tc.err)
		assert.Equal(t, tc.want, got)
		assert.NotContains(t, got, "no-at-sign",
			"the token must be derived from the sentinel, never from the wrapped text")
	}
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

// A recipient that has nowhere to deliver right now is answered as a fault
// on this side is: 451 4.3.0, so the sender keeps the message while the
// address is put right. Its token in the log differs; the reply does not.
func TestResolveError_ARecipientWithNoLiveSinkIsDeferredLikeAFault(t *testing.T) {
	assert.Equal(t, tempFail(), resolveError(forward.ErrNoLiveSink))
	assert.Equal(t, tempFail(), resolveError(errors.New("connection refused")))
}

// TestSessionRefusesAHeaderOverTheLimitBeforeVerifyingIt: reading a header
// costs the verifier more than its size. One field folded over many short
// lines is put together a line at a time, and a megabyte of them was
// measured at forty seconds of one processor, which no deadline ends. So
// the header is measured first, and one over the limit is refused for good
// without being verified or delivered.
func TestSessionRefusesAHeaderOverTheLimitBeforeVerifyingIt(t *testing.T) {
	cfg := testConfig()
	cfg.MaxHeaderBytes = 256
	verifier := &fakeVerifier{result: verify.Result{Action: verify.ActionAccept}}
	cfg.Verifier = verifier

	fake := &fakeDeliverer{known: map[string]forward.Route{
		"hello@example.com": {AddressID: "a1", Destinations: []string{"x@dest.test"}},
	}}
	addr := startServer(t, cfg, fake)

	send := func(message string) error {
		c, err := smtp.Dial(addr)
		require.NoError(t, err)
		defer func() { _ = c.Close() }()
		require.NoError(t, c.Hello("client.test"))
		require.NoError(t, c.Mail("sender@remote.test", nil))
		require.NoError(t, c.Rcpt("hello@example.com", nil))
		w, err := c.Data()
		require.NoError(t, err)
		_, err = io.WriteString(w, message)
		require.NoError(t, err)
		return w.Close()
	}

	folded := "Subject: hi\r\n" + strings.Repeat(" \r\n", 100) + "\r\nbody\r\n"
	err := send(folded)
	require.Error(t, err)
	assertSMTPCode(t, err, 552)
	var smtpErr *smtp.SMTPError
	require.ErrorAs(t, err, &smtpErr)
	assert.Equal(t, smtp.EnhancedCode{5, 3, 4}, smtpErr.EnhancedCode)
	assert.Equal(t, "Message header too large", smtpErr.Message)

	// With no blank line the whole message is header, to every reader.
	err = send(strings.Repeat("A: b\r\n", 100))
	require.Error(t, err)
	assertSMTPCode(t, err, 552)

	delivered, _, _ := fake.snapshot()
	assert.Empty(t, delivered, "a refused message must not reach the deliverer")
	_, calls := verifier.snapshot()
	assert.Zero(t, calls, "the header must be measured before it is verified")

	// The limit is on the header alone: a body of any size under the
	// message limit is none of its business, and a header of exactly the
	// limit is within it.
	header := "Subject: hi\r\n"
	header += "X-Pad: " + strings.Repeat("x", 256-len(header)-len("X-Pad: \r\n")) + "\r\n"
	require.Len(t, header, 256)
	require.NoError(t, send(header+"\r\n"+strings.Repeat("0123456789\r\n", 100)))

	delivered, _, _ = fake.snapshot()
	assert.Len(t, delivered, 1)
	_, calls = verifier.snapshot()
	assert.Equal(t, 1, calls)
}

// TestSessionRefusesAHeaderOfTooManyFieldsBeforeVerifyingIt: the other
// thing a header's cost grows with. A signature is checked by looking for
// each field it names among all the fields there are, so many names over
// many fields cost their product, in a header well within the limit on its
// bytes.
func TestSessionRefusesAHeaderOfTooManyFieldsBeforeVerifyingIt(t *testing.T) {
	cfg := testConfig()
	cfg.MaxHeaderBytes = 1 << 16
	cfg.MaxHeaderFields = 8
	verifier := &fakeVerifier{result: verify.Result{Action: verify.ActionAccept}}
	cfg.Verifier = verifier

	fake := &fakeDeliverer{known: map[string]forward.Route{
		"hello@example.com": {AddressID: "a1", Destinations: []string{"x@dest.test"}},
	}}
	addr := startServer(t, cfg, fake)

	send := func(message string) error {
		c, err := smtp.Dial(addr)
		require.NoError(t, err)
		defer func() { _ = c.Close() }()
		require.NoError(t, c.Hello("client.test"))
		require.NoError(t, c.Mail("sender@remote.test", nil))
		require.NoError(t, c.Rcpt("hello@example.com", nil))
		w, err := c.Data()
		require.NoError(t, err)
		_, err = io.WriteString(w, message)
		require.NoError(t, err)
		return w.Close()
	}

	err := send(strings.Repeat("A: b\r\n", 9) + "\r\nbody\r\n")
	require.Error(t, err)
	assertSMTPCode(t, err, 552)
	var smtpErr *smtp.SMTPError
	require.ErrorAs(t, err, &smtpErr)
	assert.Equal(t, smtp.EnhancedCode{5, 3, 4}, smtpErr.EnhancedCode)
	assert.Equal(t, "Message header has too many fields", smtpErr.Message)

	delivered, _, _ := fake.snapshot()
	assert.Empty(t, delivered, "a refused message must not reach the deliverer")
	_, calls := verifier.snapshot()
	assert.Zero(t, calls, "the fields must be counted before the header is verified")

	// Eight fields are eight however many lines each is folded over, and
	// the lines of the body are not fields.
	folded := strings.Repeat("A: b\r\n c\r\n\td\r\n", 8)
	require.NoError(t, send(folded+"\r\n"+strings.Repeat("E: f\r\n", 100)))

	delivered, _, _ = fake.snapshot()
	assert.Len(t, delivered, 1)
}
