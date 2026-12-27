package forward

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/mailvault/mailvault/domain/verify"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type fakeRepo struct {
	routes map[string]Route
	err    error
}

func (f *fakeRepo) ResolveRecipient(_ context.Context, domain, lp string) (Route, error) {
	if f.err != nil {
		return Route{}, f.err
	}
	r, ok := f.routes[lp+"@"+domain]
	if !ok {
		return Route{}, ErrRecipientNotFound
	}
	return r, nil
}

type sent struct {
	from string
	to   []string
	raw  []byte
}

type fakeRelay struct {
	sends    []sent
	outcomes func(to []string) []Outcome
	err      error
	calls    int
	// onSend, if set, is called at the top of Send, before anything else —
	// used to observe ordering against another fake without a second relay.
	onSend func()
}

func (f *fakeRelay) Send(_ context.Context, from string, to []string, header string, raw []byte) ([]Outcome, error) {
	f.calls++
	if f.onSend != nil {
		f.onSend()
	}
	// What a relay is sent is one message: the two as they go on the wire.
	f.sends = append(f.sends, sent{from, append([]string(nil), to...), append([]byte(header), raw...)})
	if f.err != nil {
		return nil, f.err
	}
	if f.outcomes != nil {
		return f.outcomes(to), nil
	}
	out := make([]Outcome, len(to))
	for i, d := range to {
		out[i] = Outcome{Destination: d}
	}
	return out, nil
}

func newFakeRelay() *fakeRelay {
	return &fakeRelay{}
}

func newUC(relay *fakeRelay, poster Poster) *UseCase {
	return newUCWithDepositor(relay, poster, nil)
}

func newUCWithDepositor(relay *fakeRelay, poster Poster, depositor Depositor) *UseCase {
	uc := New(&fakeRepo{}, relay, poster, depositor, Config{BounceAddress: "mailer-daemon@mx.test", Hostname: "mx.test"},
		slog.New(slog.NewTextHandler(io.Discard, nil)))
	uc.now = func() time.Time { return time.Date(2026, 9, 4, 12, 0, 0, 0, time.UTC) }
	return uc
}

var rawMsg = []byte("From: a@sender.test\r\nTo: hello@example.com\r\nSubject: hi\r\n\r\nbody line\r\n")

func env() Envelope {
	return Envelope{HeloDomain: "client.test", RemoteIP: net.ParseIP("203.0.113.9"),
		MailFrom:          "a@sender.test",
		AuthResultsHeader: "Authentication-Results: mx.test; spf=pass\r\n", Action: verify.ActionAccept}
}

func route(id, rcpt string, dests ...string) Route {
	return Route{AddressID: id, Recipient: rcpt, Destinations: dests}
}

func TestDeliver_BodyIsByteIdentical(t *testing.T) {
	relay := &fakeRelay{}
	require.NoError(t, newUC(relay, nil).Deliver(context.Background(),
		[]Route{route("a1", "hello@example.com", "me@dest.test")}, rawMsg, env()))
	require.Len(t, relay.sends, 1)
	assert.True(t, strings.HasSuffix(string(relay.sends[0].raw), string(rawMsg)),
		"relayed message must end with the original bytes unchanged")
}

func TestDeliver_PrependsExactlyTwoHeaders(t *testing.T) {
	relay := &fakeRelay{}
	require.NoError(t, newUC(relay, nil).Deliver(context.Background(),
		[]Route{route("a1", "hello@example.com", "me@dest.test")}, rawMsg, env()))
	got := string(relay.sends[0].raw)
	prefix := strings.TrimSuffix(got, string(rawMsg))
	lines := strings.Split(strings.TrimSuffix(prefix, "\r\n"), "\r\n")
	require.Len(t, lines, 2)
	assert.Equal(t, "Received: from client.test (203.0.113.9) by mx.test (MailVault) with ESMTP for hello@example.com; Fri, 04 Sep 2026 12:00:00 +0000", lines[0])
	assert.Equal(t, "Authentication-Results: mx.test; spf=pass", lines[1])
}

func TestDeliver_NoVerifierPrependsOnlyReceived(t *testing.T) {
	relay := &fakeRelay{}
	e := env()
	e.AuthResultsHeader = ""
	require.NoError(t, newUC(relay, nil).Deliver(context.Background(),
		[]Route{route("a1", "hello@example.com", "me@dest.test")}, rawMsg, e))
	prefix := strings.TrimSuffix(string(relay.sends[0].raw), string(rawMsg))
	assert.Equal(t, 1, strings.Count(prefix, "\r\n"))
	assert.True(t, strings.HasPrefix(prefix, "Received: "))
}

func TestDeliver_QuarantineAddsActionHeader(t *testing.T) {
	relay := &fakeRelay{}
	e := env()
	e.Action = verify.ActionQuarantine
	require.NoError(t, newUC(relay, nil).Deliver(context.Background(),
		[]Route{route("a1", "hello@example.com", "me@dest.test")}, rawMsg, e))
	prefix := strings.TrimSuffix(string(relay.sends[0].raw), string(rawMsg))
	lines := strings.Split(strings.TrimSuffix(prefix, "\r\n"), "\r\n")
	require.Len(t, lines, 3)
	assert.Equal(t, "X-MailVault-Action: quarantine", lines[2])
}

func TestDeliver_EnvelopeSenderIsBounceAddress(t *testing.T) {
	relay := &fakeRelay{}
	require.NoError(t, newUC(relay, nil).Deliver(context.Background(),
		[]Route{route("a1", "hello@example.com", "me@dest.test")}, rawMsg, env()))
	assert.Equal(t, "mailer-daemon@mx.test", relay.sends[0].from)
}

func TestDeliver_DedupesDestinationsAcrossRoutes(t *testing.T) {
	relay := &fakeRelay{}
	require.NoError(t, newUC(relay, nil).Deliver(context.Background(), []Route{
		route("a1", "a@example.com", "me@dest.test", "other@dest.test"),
		route("a2", "b@example.com", "me@dest.test"),
	}, rawMsg, env()))
	require.Len(t, relay.sends, 1, "one relay transaction per message")
	assert.Equal(t, []string{"me@dest.test", "other@dest.test"}, relay.sends[0].to)
}

func TestDeliver_MultipleRoutesOmitTheForClause(t *testing.T) {
	relay := &fakeRelay{}
	require.NoError(t, newUC(relay, nil).Deliver(context.Background(), []Route{
		route("a1", "a@example.com", "x@dest.test"), route("a2", "b@example.com", "y@dest.test"),
	}, rawMsg, env()))
	first := strings.SplitN(string(relay.sends[0].raw), "\r\n", 2)[0]
	assert.NotContains(t, first, " for ")
	assert.NotContains(t, first, "a@example.com")
}

func TestDeliver_TooManyReceivedIsPermanent(t *testing.T) {
	relay := &fakeRelay{}
	uc := newUC(relay, nil)
	hops := strings.Repeat("Received: from x by y; Mon, 01 Jan 2026 00:00:00 +0000\r\n", DefaultMaxReceived+1)
	err := uc.Deliver(context.Background(), []Route{route("a1", "a@example.com", "x@dest.test")},
		[]byte(hops+"Subject: loop\r\n\r\nbody\r\n"), env())
	assert.ErrorIs(t, err, ErrTooManyHops)
	assert.Empty(t, relay.sends, "loop guard runs before the relay is touched")
}

func TestDeliver_ReceivedInBodyDoesNotCountAsAHop(t *testing.T) {
	relay := &fakeRelay{}
	body := strings.Repeat("Received: from x by y; Mon, 01 Jan 2026 00:00:00 +0000\r\n", DefaultMaxReceived+1)
	err := newUC(relay, nil).Deliver(context.Background(), []Route{route("a1", "a@example.com", "x@dest.test")},
		[]byte("Subject: quoted\r\n\r\n"+body), env())
	assert.NoError(t, err)
}

func TestDeliver_PermanentOutcomeWinsOverTemporary(t *testing.T) {
	relay := &fakeRelay{outcomes: func(to []string) []Outcome {
		return []Outcome{
			{Destination: to[0], Err: &RelayError{Code: 451, Msg: "later"}},
			{Destination: to[1], Err: &RelayError{Code: 550, Permanent: true, Msg: "no"}},
		}
	}}
	err := newUC(relay, nil).Deliver(context.Background(),
		[]Route{route("a1", "a@example.com", "x@dest.test", "y@dest.test")}, rawMsg, env())
	assert.ErrorIs(t, err, ErrRelayPermanent)
}

func TestDeliver_TemporaryOutcomeIsTemporary(t *testing.T) {
	relay := &fakeRelay{outcomes: func(to []string) []Outcome {
		return []Outcome{{Destination: to[0], Err: &RelayError{Code: 421, Msg: "busy"}}}
	}}
	err := newUC(relay, nil).Deliver(context.Background(),
		[]Route{route("a1", "a@example.com", "x@dest.test")}, rawMsg, env())
	assert.ErrorIs(t, err, ErrRelayTemporary)
}

func TestDeliver_RelayTransportErrorIsTemporary(t *testing.T) {
	relay := &fakeRelay{err: errors.New("dial tcp: connection refused")}
	err := newUC(relay, nil).Deliver(context.Background(),
		[]Route{route("a1", "a@example.com", "x@dest.test")}, rawMsg, env())
	assert.ErrorIs(t, err, ErrRelayTemporary)
}

func TestDeliver_ReceivedHeaderNeverContainsPeerControlCharacters(t *testing.T) {
	relay := &fakeRelay{}
	e := env()
	e.HeloDomain = "evil\r\nX-Injected: yes"
	require.NoError(t, newUC(relay, nil).Deliver(context.Background(),
		[]Route{route("a1", "a@example.com", "x@dest.test")}, rawMsg, e))
	prefix := strings.TrimSuffix(string(relay.sends[0].raw), string(rawMsg))
	// The letters "X-Injected" may legitimately survive sanitisation (they are
	// printable ASCII); the property under test is that a peer-supplied CR/LF
	// can never start a new header line.
	assert.NotContains(t, prefix, "\r\nX-Injected")
	assert.Equal(t, 2, strings.Count(prefix, "\r\n"))
}

func TestResolve_NormalisesBeforeLookup(t *testing.T) {
	repo := &fakeRepo{routes: map[string]Route{"hello@example.com": route("a1", "hello@example.com", "x@dest.test")}}
	uc := New(repo, &fakeRelay{}, nil, nil, Config{}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	r, err := uc.Resolve(context.Background(), " Hello@Example.COM ")
	require.NoError(t, err)
	assert.Equal(t, "a1", r.AddressID)
	assert.Equal(t, "hello@example.com", r.Recipient)
}

func TestResolve_InvalidAddress(t *testing.T) {
	uc := New(&fakeRepo{}, &fakeRelay{}, nil, nil, Config{}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	_, err := uc.Resolve(context.Background(), "nope")
	assert.ErrorIs(t, err, ErrInvalidAddress)
}

func TestResolve_PassesRepositoryErrorsThrough(t *testing.T) {
	for _, want := range []error{ErrDomainNotFound, ErrDomainNotVerified, ErrDomainContested, ErrRecipientNotFound} {
		uc := New(&fakeRepo{err: want}, &fakeRelay{}, nil, nil, Config{}, slog.New(slog.NewTextHandler(io.Discard, nil)))
		_, err := uc.Resolve(context.Background(), "a@b.test")
		assert.ErrorIs(t, err, want)
	}
}

// TestDeliver_NullReversePathIsPreserved pins RFC 5321 §4.5.5: a message
// whose reverse-path is null (`MAIL FROM:<>`) is itself a bounce or a
// notification, and relaying it with a real envelope sender invites the
// destination to bounce the bounce — the loop RFC 5321 makes the null sender
// exist to prevent. Rewriting the sender is right for ordinary mail and
// wrong for exactly this case.
func TestDeliver_NullReversePathIsPreserved(t *testing.T) {
	relay := &fakeRelay{}
	e := env()
	e.MailFrom = ""
	require.NoError(t, newUC(relay, nil).Deliver(context.Background(),
		[]Route{route("a1", "hello@example.com", "me@dest.test")}, rawMsg, e))
	require.Len(t, relay.sends, 1)
	assert.Equal(t, "", relay.sends[0].from,
		"a null reverse-path must stay null on the outbound leg, not become the bounce address")
}

// TestResolve_BounceAddressIsNeverDeliverable pins the guard that makes
// the envelope sender rewrite safe to combine with hosting the bounce
// domain. Nothing stops an operator hosting the same domain their
// FORWARD_BOUNCE_ADDRESS lives on, and a catch-all there would then accept
// the bounce for a forwarded message, forward it onward, and — since that
// copy leaves with the bounce address as its sender again — feed itself. The
// Received: loop guard only catches this after MaxReceived round trips; this
// refuses it at RCPT, before any of them.
func TestResolve_BounceAddressIsNeverDeliverable(t *testing.T) {
	repo := &fakeRepo{routes: map[string]Route{
		"mailer-daemon@mx.test": route("a1", "mailer-daemon@mx.test", "x@dest.test"),
	}}
	uc := New(repo, &fakeRelay{}, nil, nil, Config{BounceAddress: "mailer-daemon@mx.test", Hostname: "mx.test"},
		slog.New(slog.NewTextHandler(io.Discard, nil)))

	// The repository would happily route it — the refusal must come first.
	_, err := uc.Resolve(context.Background(), " Mailer-Daemon@MX.test ")
	assert.ErrorIs(t, err, ErrRecipientNotFound,
		"the bounce mailbox must be refused whatever the database says, and in any case")

	// Every other address on the same domain still resolves normally.
	repo.routes["hello@mx.test"] = route("a2", "hello@mx.test", "x@dest.test")
	r, err := uc.Resolve(context.Background(), "hello@mx.test")
	require.NoError(t, err)
	assert.Equal(t, "a2", r.AddressID)
}

// TestResolve_EmptyBounceAddressBlocksNothing guards the degenerate case: a
// zero Config (which several tests and any caller that forgot to set one
// use) must not turn every recipient into "not found".
func TestResolve_EmptyBounceAddressBlocksNothing(t *testing.T) {
	repo := &fakeRepo{routes: map[string]Route{"hello@example.com": route("a1", "hello@example.com", "x@dest.test")}}
	uc := New(repo, &fakeRelay{}, nil, nil, Config{}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	r, err := uc.Resolve(context.Background(), "hello@example.com")
	require.NoError(t, err)
	assert.Equal(t, "a1", r.AddressID)
}

// --- fake poster -------------------------------------------------------

// fakePoster stands in for Poster the way fakeRelay stands in for Relay.
type fakePoster struct {
	calls   int
	targets []PostTarget
	raw     []byte
	env     PostEnvelope
	results map[string]error // endpoint id -> error to return
	err     error            // whole-call failure
	// outcomes, if non-nil, is returned as it is instead of one per target.
	outcomes []PostOutcome
	// onPost, if set, is called at the top of Post, before anything else —
	// used to observe ordering against fakeRelay.onSend without a second
	// wrapper type.
	onPost func()
}

func (f *fakePoster) Post(_ context.Context, targets []PostTarget, raw []byte, env PostEnvelope) ([]PostOutcome, error) {
	f.calls++
	if f.onPost != nil {
		f.onPost()
	}
	f.targets = targets
	f.raw = append([]byte(nil), raw...)
	f.env = env
	if f.err != nil {
		return nil, f.err
	}
	if f.outcomes != nil {
		return f.outcomes, nil
	}
	out := make([]PostOutcome, 0, len(targets))
	for _, t := range targets {
		out = append(out, PostOutcome{EndpointID: t.Endpoint.ID, Err: f.results[t.Endpoint.ID]})
	}
	return out, nil
}

// --- fake depositor ----------------------------------------------------

// fakeDepositor stands in for Depositor the way fakePoster stands in for
// Poster.
type fakeDepositor struct {
	calls   int
	targets []DepositTarget
	raw     []byte
	env     PostEnvelope
	results map[string]error // inbox id -> error to return
	err     error            // whole-call failure
	// outcomes, if non-nil, is returned as it is instead of one per target.
	outcomes []DepositOutcome
	// onDeposit, if set, is called at the top of Deposit, before anything
	// else — used to observe ordering against the other fakes.
	onDeposit func()
}

func (f *fakeDepositor) Deposit(_ context.Context, targets []DepositTarget, raw []byte, env PostEnvelope) ([]DepositOutcome, error) {
	f.calls++
	if f.onDeposit != nil {
		f.onDeposit()
	}
	f.targets = targets
	f.raw = append([]byte(nil), raw...)
	f.env = env
	if f.err != nil {
		return nil, f.err
	}
	if f.outcomes != nil {
		return f.outcomes, nil
	}
	out := make([]DepositOutcome, 0, len(targets))
	for _, t := range targets {
		out = append(out, DepositOutcome{InboxID: t.Inbox.ID, Err: f.results[t.Inbox.ID]})
	}
	return out, nil
}

func routeWithInbox(id string) Route {
	return Route{
		AddressID:    "addr-1",
		Recipient:    "hi@example.com",
		Destinations: []string{"you@elsewhere.test"},
		Inbox:        &Inbox{ID: id, AgeRecipient: "age1test"},
	}
}

func routeWithEndpoint(id string) Route {
	return Route{
		AddressID:    "addr-1",
		Recipient:    "hi@example.com",
		Destinations: []string{"you@elsewhere.test"},
		Endpoints:    []Endpoint{{ID: id, URL: "https://hook.test", Format: "json"}},
	}
}

// --- tests ---------------------------------------------------------------

func TestDeliver_PostsBeforeRelaying(t *testing.T) {
	// Order matters. Posting first means a relay failure duplicates POSTs on
	// the sender's retry, and those carry an idempotency key the receiver can
	// dedupe on. Relaying first would duplicate mailbox deliveries instead,
	// which nothing can dedupe.
	relay, poster := newFakeRelay(), &fakePoster{results: map[string]error{}}
	var order []string
	relay.onSend = func() { order = append(order, "relay") }
	poster.onPost = func() { order = append(order, "post") }

	uc := newUC(relay, poster)
	err := uc.Deliver(context.Background(), []Route{routeWithEndpoint("ep-1")},
		rawMsg, Envelope{MailFrom: "a@sender.test"})
	require.NoError(t, err)

	require.Equal(t, []string{"post", "relay"}, order)
}

func TestDeliver_PostsTheOriginalBytesNotTheRelayCopy(t *testing.T) {
	// The relay gets a Received: line prepended. The endpoint must not: we
	// are not relaying to an MTA, and hookpayload adds the
	// Authentication-Results header itself.
	relay, poster := newFakeRelay(), &fakePoster{results: map[string]error{}}
	uc := newUC(relay, poster)

	err := uc.Deliver(context.Background(), []Route{routeWithEndpoint("ep-1")},
		rawMsg, Envelope{
			MailFrom:          "a@sender.test",
			AuthResultsHeader: "Authentication-Results: mx.test; spf=pass\r\n",
		})
	require.NoError(t, err)

	assert.Equal(t, rawMsg, poster.raw, "the poster gets raw, unmodified")
	require.Len(t, relay.sends, 1)
	assert.Contains(t, string(relay.sends[0].raw), "Received:", "the relay still gets the trace header")
	assert.NotContains(t, string(poster.raw), "Received:")
}

func TestDeliver_APostFailureTempFailsTheTransaction(t *testing.T) {
	relay, poster := newFakeRelay(), &fakePoster{
		results: map[string]error{"ep-1": &PostError{Status: 500, Permanent: false}},
	}
	uc := newUC(relay, poster)

	err := uc.Deliver(context.Background(), []Route{routeWithEndpoint("ep-1")},
		rawMsg, Envelope{MailFrom: "a@sender.test"})
	assert.ErrorIs(t, err, ErrPostTemporary)

	// And the relay was never called: 451 means the sender retransmits, and
	// relaying now would guarantee a duplicate mailbox delivery.
	assert.Zero(t, relay.calls)
}

func TestDeliver_APermanentPostFailureIsPermanent(t *testing.T) {
	relay, poster := newFakeRelay(), &fakePoster{
		results: map[string]error{"ep-1": &PostError{Status: 410, Permanent: true}},
	}
	uc := newUC(relay, poster)

	err := uc.Deliver(context.Background(), []Route{routeWithEndpoint("ep-1")},
		rawMsg, Envelope{MailFrom: "a@sender.test"})
	assert.ErrorIs(t, err, ErrPostPermanent)
}

func TestDeliver_AMixedBatchResolvesToPermanent(t *testing.T) {
	relay := newFakeRelay()
	poster := &fakePoster{results: map[string]error{
		"ep-1": &PostError{Status: 500, Permanent: false},
		"ep-2": &PostError{Status: 410, Permanent: true},
	}}
	route := routeWithEndpoint("ep-1")
	route.Endpoints = append(route.Endpoints, Endpoint{ID: "ep-2", URL: "https://other.test", Format: "json"})

	uc := newUC(relay, poster)
	err := uc.Deliver(context.Background(), []Route{route},
		rawMsg, Envelope{MailFrom: "a@sender.test"})
	assert.ErrorIs(t, err, ErrPostPermanent)
}

func TestDeliver_WithNoEndpointsNeverCallsThePoster(t *testing.T) {
	relay, poster := newFakeRelay(), &fakePoster{results: map[string]error{}}
	uc := newUC(relay, poster)

	route := routeWithEndpoint("ep-1")
	route.Endpoints = nil

	err := uc.Deliver(context.Background(), []Route{route},
		rawMsg, Envelope{MailFrom: "a@sender.test"})
	require.NoError(t, err)
	assert.Zero(t, poster.calls)
	assert.Equal(t, 1, relay.calls)
}

func TestDeliver_WithANilPosterAndEndpointsIsPermanent(t *testing.T) {
	// A deployment with no poster wired but endpoints in the database is
	// misconfigured. Silently forwarding and dropping the endpoint half
	// would be the worst outcome: the customer believes their webhook is
	// live and it never fires.
	relay := newFakeRelay()
	uc := newUC(relay, nil)

	err := uc.Deliver(context.Background(), []Route{routeWithEndpoint("ep-1")},
		rawMsg, Envelope{MailFrom: "a@sender.test"})
	assert.ErrorIs(t, err, ErrPostPermanent)
	assert.Zero(t, relay.calls)
}

func TestDeliver_AnAddressWithOnlyEndpointsSkipsTheRelay(t *testing.T) {
	relay, poster := newFakeRelay(), &fakePoster{results: map[string]error{}}
	route := routeWithEndpoint("ep-1")
	route.Destinations = nil

	uc := newUC(relay, poster)
	err := uc.Deliver(context.Background(), []Route{route},
		rawMsg, Envelope{MailFrom: "a@sender.test"})
	require.NoError(t, err)

	assert.Equal(t, 1, poster.calls)
	assert.Zero(t, relay.calls, "no destinations means no relay transaction at all")
}

func TestDeliver_ARouteWithNoLiveSinkTempFails(t *testing.T) {
	// The seam between the resolve SQL and this use case. The SQL filters
	// attached endpoints to state = 'verified', so an endpoint-only address
	// whose only endpoint is still pending — or was just deleted, which
	// cascades the attachment away — resolves to a route with no
	// destinations AND no endpoints.
	//
	// Before this guard that combination returned nil: post() saw zero
	// targets and did nothing, the len(dests) == 0 branch logged "posted to
	// endpoints only", and the SMTP layer answered 250 for a message that
	// was never relayed, never posted, never bounced and never retried.
	//
	// Temporary, not permanent: verifying the endpoint makes the sender's
	// next retry succeed, so bouncing now would throw away a message that
	// an operator is in the middle of bringing a receiver up for.
	relay, poster := newFakeRelay(), &fakePoster{results: map[string]error{}}
	route := routeWithEndpoint("ep-1")
	route.Destinations = nil
	route.Endpoints = nil // every sink unverified or deleted

	uc := newUC(relay, poster)
	err := uc.Deliver(context.Background(), []Route{route},
		rawMsg, Envelope{MailFrom: "a@sender.test"})

	assert.ErrorIs(t, err, ErrPostTemporary,
		"a message with nowhere to go must defer, never be accepted and dropped")
	assert.Zero(t, relay.calls)
	assert.Zero(t, poster.calls)
}

func TestDeliver_DeduplicatesAnEndpointSharedByTwoRecipients(t *testing.T) {
	// Two recipients on the same message both posting to one endpoint is
	// two deliveries, not one: they have different recipients and therefore
	// different idempotency keys, and the receiver needs both.
	relay, poster := newFakeRelay(), &fakePoster{results: map[string]error{}}
	a := routeWithEndpoint("ep-1")
	b := routeWithEndpoint("ep-1")
	b.AddressID, b.Recipient = "addr-2", "other@example.com"

	uc := newUC(relay, poster)
	require.NoError(t, uc.Deliver(context.Background(), []Route{a, b},
		rawMsg, Envelope{MailFrom: "a@sender.test"}))

	require.Len(t, poster.targets, 2)
	assert.Equal(t, "hi@example.com", poster.targets[0].Recipient)
	assert.Equal(t, "other@example.com", poster.targets[1].Recipient)
}

func TestDeliver_DepositsBeforeRelaying(t *testing.T) {
	// The same reasoning as posting before relaying: a retry after a relay
	// failure deposits again under the same idempotency key and stores
	// nothing new, while a duplicate mailbox delivery cannot be deduped.
	relay, depositor := newFakeRelay(), &fakeDepositor{}
	var order []string
	relay.onSend = func() { order = append(order, "relay") }
	depositor.onDeposit = func() { order = append(order, "deposit") }

	uc := newUCWithDepositor(relay, nil, depositor)
	require.NoError(t, uc.Deliver(context.Background(), []Route{routeWithInbox("in-1")}, rawMsg, env()))

	assert.Equal(t, []string{"deposit", "relay"}, order)
}

func TestDeliver_DepositsTheOriginalBytes(t *testing.T) {
	relay, depositor := newFakeRelay(), &fakeDepositor{}

	uc := newUCWithDepositor(relay, nil, depositor)
	require.NoError(t, uc.Deliver(context.Background(), []Route{routeWithInbox("in-1")}, rawMsg, env()))

	assert.Equal(t, rawMsg, depositor.raw, "the depositor gets raw, unmodified")
	require.Len(t, relay.sends, 1)
	assert.NotEqual(t, rawMsg, relay.sends[0].raw, "the relay still gets the prefixed copy")
}

func TestDeliver_AnAddressWithOnlyAnInboxSkipsTheRelay(t *testing.T) {
	relay, depositor := newFakeRelay(), &fakeDepositor{}
	r := routeWithInbox("in-1")
	r.Destinations = nil
	r.ViaCatchAll = true

	uc := newUCWithDepositor(relay, nil, depositor)
	require.NoError(t, uc.Deliver(context.Background(), []Route{r}, rawMsg, env()))

	assert.Equal(t, []DepositTarget{{
		Inbox:       Inbox{ID: "in-1", AgeRecipient: "age1test"},
		Recipient:   "hi@example.com",
		AddressID:   "addr-1",
		ViaCatchAll: true,
	}}, depositor.targets)
	assert.Zero(t, relay.calls, "no destinations means no relay transaction at all")
}

func TestDeliver_ADepositFailureTempFailsAndSkipsTheRelay(t *testing.T) {
	relay := newFakeRelay()
	depositor := &fakeDepositor{results: map[string]error{"in-1": &PostError{Permanent: false}}}

	uc := newUCWithDepositor(relay, nil, depositor)
	err := uc.Deliver(context.Background(), []Route{routeWithInbox("in-1")}, rawMsg, env())

	assert.ErrorIs(t, err, ErrPostTemporary)
	assert.Zero(t, relay.calls, "the sender will retransmit, so relaying now would duplicate")
}

func TestDeliver_APermanentDepositFailureIsPermanent(t *testing.T) {
	relay := newFakeRelay()
	depositor := &fakeDepositor{results: map[string]error{"in-1": &PostError{Permanent: true}}}

	uc := newUCWithDepositor(relay, nil, depositor)
	err := uc.Deliver(context.Background(), []Route{routeWithInbox("in-1")}, rawMsg, env())

	assert.ErrorIs(t, err, ErrPostPermanent)
	assert.Zero(t, relay.calls)
}

func TestDeliver_ADepositorErrorIsTemporary(t *testing.T) {
	relay, depositor := newFakeRelay(), &fakeDepositor{err: errors.New("boom")}

	uc := newUCWithDepositor(relay, nil, depositor)
	err := uc.Deliver(context.Background(), []Route{routeWithInbox("in-1")}, rawMsg, env())

	assert.ErrorIs(t, err, ErrPostTemporary)
	assert.Zero(t, relay.calls)
}

// A target the transport reported nothing about may not have been served, so a
// 250 for it could lose the message.
func TestDeliver_ADepositorMustReportOneOutcomePerTarget(t *testing.T) {
	a, b := routeWithInbox("in-1"), routeWithInbox("in-2")
	b.AddressID, b.Recipient = "addr-2", "other@example.com"
	ok := DepositOutcome{InboxID: "in-1"}

	for name, outcomes := range map[string][]DepositOutcome{
		"none": {}, "too few": {ok}, "too many": {ok, ok, ok},
	} {
		t.Run(name, func(t *testing.T) {
			relay, depositor := newFakeRelay(), &fakeDepositor{outcomes: outcomes}

			uc := newUCWithDepositor(relay, nil, depositor)
			err := uc.Deliver(context.Background(), []Route{a, b}, rawMsg, env())

			assert.ErrorIs(t, err, ErrPostTemporary)
			assert.Zero(t, relay.calls)
		})
	}
}

func TestDeliver_APosterMustReportOneOutcomePerTarget(t *testing.T) {
	a, b := routeWithEndpoint("ep-1"), routeWithEndpoint("ep-2")
	b.AddressID, b.Recipient = "addr-2", "other@example.com"
	ok := PostOutcome{EndpointID: "ep-1"}

	for name, outcomes := range map[string][]PostOutcome{
		"none": {}, "too few": {ok}, "too many": {ok, ok, ok},
	} {
		t.Run(name, func(t *testing.T) {
			relay, poster := newFakeRelay(), &fakePoster{outcomes: outcomes}

			uc := newUC(relay, poster)
			err := uc.Deliver(context.Background(), []Route{a, b}, rawMsg, env())

			assert.ErrorIs(t, err, ErrPostTemporary)
			assert.Zero(t, relay.calls)
		})
	}
}

// The deposit and the post are one stage: a permanent failure of either wins,
// otherwise any failure defers. The relay runs, and so has a say, only when both
// succeeded.
func TestDeliver_DepositAndPostOutcomesCollapseTogether(t *testing.T) {
	temporary := &PostError{Permanent: false}
	permanent := &PostError{Permanent: true}

	tests := []struct {
		name       string
		deposit    error
		post       error
		relay      error
		want       error
		relayCalls int
	}{
		{"deposit temporary, post ok", temporary, nil, nil, ErrPostTemporary, 0},
		{"deposit temporary, post temporary", temporary, temporary, nil, ErrPostTemporary, 0},
		{"deposit temporary, post permanent", temporary, permanent, nil, ErrPostPermanent, 0},
		{"deposit permanent, post ok", permanent, nil, nil, ErrPostPermanent, 0},
		{"deposit permanent, post temporary", permanent, temporary, nil, ErrPostPermanent, 0},
		{"deposit permanent, post permanent", permanent, permanent, nil, ErrPostPermanent, 0},
		{"deposit ok, post temporary", nil, temporary, nil, ErrPostTemporary, 0},
		{"deposit ok, post permanent", nil, permanent, nil, ErrPostPermanent, 0},
		{"both ok, relay ok", nil, nil, nil, nil, 1},
		{"both ok, relay temporary", nil, nil, &RelayError{Code: 451}, ErrRelayTemporary, 1},
		{"both ok, relay permanent", nil, nil, &RelayError{Code: 550, Permanent: true}, ErrRelayPermanent, 1},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			relay := &fakeRelay{outcomes: func(to []string) []Outcome {
				return []Outcome{{Destination: to[0], Err: tt.relay}}
			}}
			depositor := &fakeDepositor{results: map[string]error{"in-1": tt.deposit}}
			poster := &fakePoster{results: map[string]error{"ep-1": tt.post}}
			r := routeWithEndpoint("ep-1")
			r.Inbox = &Inbox{ID: "in-1", AgeRecipient: "age1test"}

			uc := newUCWithDepositor(relay, poster, depositor)
			err := uc.Deliver(context.Background(), []Route{r}, rawMsg, env())

			assert.ErrorIs(t, err, tt.want)
			assert.Equal(t, 1, depositor.calls, "both transports always run")
			assert.Equal(t, 1, poster.calls, "both transports always run")
			assert.Equal(t, tt.relayCalls, relay.calls)
		})
	}
}

func TestDeliver_WithANilDepositorAndAnInboxIsPermanent(t *testing.T) {
	// Forwarding and silently skipping the inbox would leave its owner
	// believing mail is being stored when it is not.
	relay := newFakeRelay()

	uc := newUCWithDepositor(relay, nil, nil)
	err := uc.Deliver(context.Background(), []Route{routeWithInbox("in-1")}, rawMsg, env())

	assert.ErrorIs(t, err, ErrPostPermanent)
	assert.Zero(t, relay.calls)
}

func TestDeliver_WithNoInboxNeverCallsTheDepositor(t *testing.T) {
	relay, depositor := newFakeRelay(), &fakeDepositor{}
	r := routeWithInbox("in-1")
	r.Inbox = nil

	uc := newUCWithDepositor(relay, nil, depositor)
	require.NoError(t, uc.Deliver(context.Background(), []Route{r}, rawMsg, env()))

	assert.Zero(t, depositor.calls)
	assert.Equal(t, 1, relay.calls)
}

func TestDeliver_TwoRecipientsSharingAnInboxAreTwoTargets(t *testing.T) {
	relay, depositor := newFakeRelay(), &fakeDepositor{}
	a, b := routeWithInbox("in-1"), routeWithInbox("in-1")
	b.AddressID, b.Recipient = "addr-2", "other@example.com"

	uc := newUCWithDepositor(relay, nil, depositor)
	require.NoError(t, uc.Deliver(context.Background(), []Route{a, b}, rawMsg, env()))

	require.Len(t, depositor.targets, 2)
	assert.Equal(t, "hi@example.com", depositor.targets[0].Recipient)
	assert.Equal(t, "other@example.com", depositor.targets[1].Recipient)
}

func TestDeliver_BothTransportsGetTheSameReceivedAt(t *testing.T) {
	relay, depositor, poster := newFakeRelay(), &fakeDepositor{}, &fakePoster{}
	r := routeWithEndpoint("ep-1")
	r.Inbox = &Inbox{ID: "in-1", AgeRecipient: "age1test"}

	uc := newUCWithDepositor(relay, poster, depositor)
	// A clock that moves on every reading, so two readings cannot agree.
	clock := time.Date(2026, 9, 4, 12, 0, 0, 0, time.UTC)
	uc.now = func() time.Time {
		clock = clock.Add(time.Second)
		return clock
	}
	require.NoError(t, uc.Deliver(context.Background(), []Route{r}, rawMsg, env()))

	assert.False(t, depositor.env.ReceivedAt.IsZero())
	assert.Equal(t, depositor.env.ReceivedAt, poster.env.ReceivedAt)
}

func TestDeliver_ARecipientWithNoSinkDefersTheWholeTransaction(t *testing.T) {
	// One recipient's sink must not stand in for another's: answering 250
	// because A was served would lose B's copy with no bounce and no retry.
	inboxOnly := routeWithInbox("in-1")
	inboxOnly.Destinations = nil
	endpointOnly := routeWithEndpoint("ep-1")
	endpointOnly.Destinations = nil

	tests := []struct {
		name string
		a    Route
	}{
		{"inbox only", inboxOnly},
		{"endpoint only", endpointOnly},
		{"destinations only", route("addr-1", "hi@example.com", "you@elsewhere.test")},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			relay, depositor, poster := newFakeRelay(), &fakeDepositor{}, &fakePoster{}
			b := route("addr-2", "other@example.com")

			uc := newUCWithDepositor(relay, poster, depositor)
			err := uc.Deliver(context.Background(), []Route{tt.a, b}, rawMsg, env())

			assert.ErrorIs(t, err, ErrPostTemporary)
			assert.Zero(t, depositor.calls, "nothing is stored, so the retry cannot duplicate")
			assert.Zero(t, poster.calls, "nothing is posted, so the retry cannot duplicate")
			assert.Zero(t, relay.calls)
		})
	}
}

func TestDeliver_WithNoRoutesTempFails(t *testing.T) {
	relay := newFakeRelay()
	err := newUC(relay, nil).Deliver(context.Background(), nil, rawMsg, env())
	assert.ErrorIs(t, err, ErrPostTemporary)
	assert.Zero(t, relay.calls)
}

func TestResolve_ARouteWithNoSinkIsATemporaryError(t *testing.T) {
	repo := &fakeRepo{routes: map[string]Route{
		"nosink@example.com":      {AddressID: "a1"},
		"inbox@example.com":       {AddressID: "a2", Inbox: &Inbox{ID: "in-1", AgeRecipient: "age1test"}},
		"endpoint@example.com":    {AddressID: "a3", Endpoints: []Endpoint{{ID: "ep-1", URL: "https://hook.test", Format: "json"}}},
		"destination@example.com": {AddressID: "a4", Destinations: []string{"x@dest.test"}},
	}}
	uc := New(repo, &fakeRelay{}, nil, nil, Config{}, slog.New(slog.NewTextHandler(io.Discard, nil)))

	r, err := uc.Resolve(context.Background(), "nosink@example.com")
	assert.ErrorIs(t, err, ErrNoLiveSink)
	assert.Equal(t, Route{}, r)

	for addr, id := range map[string]string{
		"inbox@example.com":       "a2",
		"endpoint@example.com":    "a3",
		"destination@example.com": "a4",
	} {
		r, err := uc.Resolve(context.Background(), addr)
		require.NoError(t, err, "one sink of any kind is enough: %s", addr)
		assert.Equal(t, id, r.AddressID)
	}
}

func TestResolve_NeverLogsTheRecipient(t *testing.T) {
	var logs bytes.Buffer
	repo := &fakeRepo{routes: map[string]Route{"marker-lp-4471@example.com": {AddressID: "addr-1"}}}
	uc := New(repo, &fakeRelay{}, nil, nil, Config{}, slog.New(slog.NewTextHandler(&logs, nil)))

	_, err := uc.Resolve(context.Background(), "marker-lp-4471@example.com")
	require.ErrorIs(t, err, ErrNoLiveSink)

	assert.Contains(t, logs.String(), "addr-1", "the address id is what an operator diagnoses with")
	assert.NotContains(t, logs.String(), "marker-lp-4471")
	assert.NotContains(t, err.Error(), "marker-lp-4471")
}
