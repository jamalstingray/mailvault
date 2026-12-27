package smtpd

import (
	"context"
	"io"
	"log/slog"
	"sync"
	"testing"

	"github.com/emersion/go-smtp"
	"github.com/mailvault/mailvault/domain/forward"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The tests in this file pin what a sender is told, and what has been
// delivered by then, when one message names several recipients. SMTP has a
// single reply after DATA, so the recipients of a transaction share it.
// docs/delivery.md describes the consequences for whoever runs a server or
// sends to one; its table follows these tests row by row.
//
// The real forwarding use case is wired in, with scripted transports, because
// the reply depends on how the session treats the errors that use case
// actually returns.

// The addresses the tests send to, by local part, and the one sink each has.
var severalRecipients = routeTable{
	"forward":  {AddressID: "addr-forward", Destinations: []string{"x@dest.test"}},
	"forward2": {AddressID: "addr-forward2", Destinations: []string{"y@dest.test"}},
	"hook":     {AddressID: "addr-hook", Endpoints: []forward.Endpoint{{ID: "ep-hook", URL: "https://hook.test/in", Format: "raw"}}},
	"box":      {AddressID: "addr-box", Inbox: &forward.Inbox{ID: "inbox-box", AgeRecipient: "age1test"}},
}

type routeTable map[string]forward.Route

func (rt routeTable) ResolveRecipient(_ context.Context, _, localPart string) (forward.Route, error) {
	r, ok := rt[localPart]
	if !ok {
		return forward.Route{}, forward.ErrRecipientNotFound
	}
	return r, nil
}

// transports is a relay, a poster and a depositor that fail as scripted and
// record what reached each sink.
type transports struct {
	mu sync.Mutex
	// What fails: a destination, an endpoint ID or an inbox ID, and whether
	// for good.
	failing map[string]bool

	relayed   [][]string // the destinations of each relay transaction
	posted    []delivered
	deposited []delivered
}

// delivered is one copy handed to an endpoint or an inbox.
type delivered struct {
	sink      string // endpoint or inbox ID
	recipient string
	raw       string
}

func (tr *transports) fail(sink string, permanent bool) {
	tr.mu.Lock()
	defer tr.mu.Unlock()
	if tr.failing == nil {
		tr.failing = map[string]bool{}
	}
	tr.failing[sink] = permanent
}

func (tr *transports) recover(sink string) {
	tr.mu.Lock()
	defer tr.mu.Unlock()
	delete(tr.failing, sink)
}

func (tr *transports) Send(_ context.Context, _ string, to []string, _ string, _ []byte) ([]forward.Outcome, error) {
	tr.mu.Lock()
	defer tr.mu.Unlock()
	tr.relayed = append(tr.relayed, append([]string(nil), to...))
	out := make([]forward.Outcome, 0, len(to))
	for _, d := range to {
		o := forward.Outcome{Destination: d}
		if permanent, failing := tr.failing[d]; failing {
			code := 451
			if permanent {
				code = 550
			}
			o.Err = &forward.RelayError{Code: code, Permanent: permanent, Msg: "scripted"}
		}
		out = append(out, o)
	}
	return out, nil
}

func (tr *transports) Post(_ context.Context, targets []forward.PostTarget, raw []byte, _ forward.PostEnvelope) ([]forward.PostOutcome, error) {
	tr.mu.Lock()
	defer tr.mu.Unlock()
	out := make([]forward.PostOutcome, 0, len(targets))
	for _, target := range targets {
		o := forward.PostOutcome{EndpointID: target.Endpoint.ID}
		if permanent, failing := tr.failing[target.Endpoint.ID]; failing {
			o.Err = &forward.PostError{Permanent: permanent, Reason: "scripted"}
		} else {
			tr.posted = append(tr.posted, delivered{target.Endpoint.ID, target.Recipient, string(raw)})
		}
		out = append(out, o)
	}
	return out, nil
}

func (tr *transports) Deposit(_ context.Context, targets []forward.DepositTarget, raw []byte, _ forward.PostEnvelope) ([]forward.DepositOutcome, error) {
	tr.mu.Lock()
	defer tr.mu.Unlock()
	out := make([]forward.DepositOutcome, 0, len(targets))
	for _, target := range targets {
		o := forward.DepositOutcome{InboxID: target.Inbox.ID}
		if permanent, failing := tr.failing[target.Inbox.ID]; failing {
			o.Err = &forward.PostError{Permanent: permanent, Reason: "scripted"}
		} else {
			tr.deposited = append(tr.deposited, delivered{target.Inbox.ID, target.Recipient, string(raw)})
		}
		out = append(out, o)
	}
	return out, nil
}

// arrived is what has reached each kind of sink so far.
func (tr *transports) arrived() (relayed [][]string, posted, deposited []delivered) {
	tr.mu.Lock()
	defer tr.mu.Unlock()
	return append([][]string(nil), tr.relayed...), append([]delivered(nil), tr.posted...), append([]delivered(nil), tr.deposited...)
}

func sinks(ds []delivered) []string {
	out := make([]string, 0, len(ds))
	for _, d := range ds {
		out = append(out, d.sink)
	}
	return out
}

// startSeveralRecipients starts a server over the real forwarding use case
// and the scripted transports.
func startSeveralRecipients(t *testing.T, cfg Config, tr *transports) string {
	t.Helper()
	uc := forward.New(severalRecipients, tr, tr, tr, forward.Config{Hostname: "mail.test"},
		slog.New(slog.NewTextHandler(io.Discard, nil)))
	return startServer(t, cfg, uc)
}

const severalRecipientsMessage = "Subject: hi\r\n\r\nbody\r\n"

// sendToAll sends one message to every recipient in one transaction, each of
// which must be accepted at RCPT TO, and returns the reply to DATA.
func sendToAll(t *testing.T, addr string, localParts ...string) error {
	t.Helper()

	c, err := smtp.Dial(addr)
	require.NoError(t, err)
	defer func() { _ = c.Close() }()

	require.NoError(t, c.Hello("client.test"))
	require.NoError(t, c.Mail("sender@remote.test", nil))
	for _, lp := range localParts {
		require.NoError(t, c.Rcpt(lp+"@example.com", nil), lp)
	}
	w, err := c.Data()
	require.NoError(t, err)
	_, err = io.WriteString(w, severalRecipientsMessage)
	require.NoError(t, err)
	return w.Close()
}

func TestSeveralRecipients_ShareTheReplyToData(t *testing.T) {
	type failure struct {
		sink      string
		permanent bool
	}
	cases := []struct {
		name       string
		recipients []string
		fails      []failure
		// 0 is success. Otherwise every recipient of the transaction gets
		// this code, whichever of them it is about.
		wantCode      int
		wantRelayed   [][]string
		wantPosted    []string
		wantDeposited []string
	}{
		{
			name:          "every sink accepts",
			recipients:    []string{"forward", "hook", "box"},
			wantRelayed:   [][]string{{"x@dest.test"}},
			wantPosted:    []string{"ep-hook"},
			wantDeposited: []string{"inbox-box"},
		},
		{
			// The forwarded recipient waits for someone else's endpoint: its
			// copy is not relayed until the sender's retry finds the
			// endpoint up.
			name:          "one recipient's endpoint is down for now",
			recipients:    []string{"forward", "hook"},
			fails:         []failure{{"ep-hook", false}},
			wantCode:      451,
			wantRelayed:   nil,
			wantPosted:    []string{},
			wantDeposited: []string{},
		},
		{
			// The sender is told the message failed for both, and it has
			// failed for both: the forwarded copy is never relayed.
			name:          "one recipient's endpoint is gone for good",
			recipients:    []string{"forward", "hook"},
			fails:         []failure{{"ep-hook", true}},
			wantCode:      554,
			wantRelayed:   nil,
			wantPosted:    []string{},
			wantDeposited: []string{},
		},
		{
			// The endpoint and the inbox already have their copies when the
			// relay fails. The retry gives them a second one.
			name:          "the relay is down for now",
			recipients:    []string{"forward", "hook", "box"},
			fails:         []failure{{"x@dest.test", false}},
			wantCode:      451,
			wantRelayed:   [][]string{{"x@dest.test"}},
			wantPosted:    []string{"ep-hook"},
			wantDeposited: []string{"inbox-box"},
		},
		{
			// One destination took the message, and the retry gives it a
			// second copy: nothing here can tell a mailbox it is a repeat.
			name:          "the relay refuses one destination for now",
			recipients:    []string{"forward", "forward2"},
			fails:         []failure{{"y@dest.test", false}},
			wantCode:      451,
			wantRelayed:   [][]string{{"x@dest.test", "y@dest.test"}},
			wantPosted:    []string{},
			wantDeposited: []string{},
		},
		{
			// One destination took the message and the sender is told it was
			// not delivered: the bounce names both recipients.
			name:          "the relay refuses one destination for good",
			recipients:    []string{"forward", "forward2"},
			fails:         []failure{{"y@dest.test", true}},
			wantCode:      554,
			wantRelayed:   [][]string{{"x@dest.test", "y@dest.test"}},
			wantPosted:    []string{},
			wantDeposited: []string{},
		},
		{
			// Retrying could only repeat the refusal, so the answer is final
			// even though another destination only asked for more time.
			name:          "the relay refuses one destination for good and another for now",
			recipients:    []string{"forward", "forward2"},
			fails:         []failure{{"x@dest.test", false}, {"y@dest.test", true}},
			wantCode:      554,
			wantRelayed:   [][]string{{"x@dest.test", "y@dest.test"}},
			wantPosted:    []string{},
			wantDeposited: []string{},
		},
		{
			// Inboxes and endpoints are one stage and both always run, so
			// the endpoint has its copy although the sender is told the
			// message failed.
			name:          "one recipient's inbox refuses for good beside an endpoint",
			recipients:    []string{"box", "hook"},
			fails:         []failure{{"inbox-box", true}},
			wantCode:      554,
			wantRelayed:   nil,
			wantPosted:    []string{"ep-hook"},
			wantDeposited: []string{},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tr := &transports{}
			for _, f := range tc.fails {
				tr.fail(f.sink, f.permanent)
			}
			addr := startSeveralRecipients(t, testConfig(), tr)

			err := sendToAll(t, addr, tc.recipients...)
			if tc.wantCode == 0 {
				require.NoError(t, err)
			} else {
				require.Error(t, err)
				assertSMTPCode(t, err, tc.wantCode)
			}

			relayed, posted, deposited := tr.arrived()
			assert.Equal(t, tc.wantRelayed, relayed, "relayed")
			assert.ElementsMatch(t, tc.wantPosted, sinks(posted), "posted to endpoints")
			assert.ElementsMatch(t, tc.wantDeposited, sinks(deposited), "stored in inboxes")
		})
	}
}

// A sender that is told 451 sends the whole message again, to every
// recipient. What had already arrived arrives a second time, byte for byte
// and for the same recipient, which is what lets an inbox or a receiver
// recognise it: the idempotency key is made of exactly those two.
func TestSeveralRecipients_ARetryRepeatsWhatHadAlreadyArrived(t *testing.T) {
	tr := &transports{}
	tr.fail("x@dest.test", false)
	addr := startSeveralRecipients(t, testConfig(), tr)

	err := sendToAll(t, addr, "forward", "hook", "box")
	require.Error(t, err)
	assertSMTPCode(t, err, 451)

	tr.recover("x@dest.test")
	require.NoError(t, sendToAll(t, addr, "forward", "hook", "box"))

	relayed, posted, deposited := tr.arrived()
	assert.Len(t, relayed, 2, "one relay transaction for each attempt")
	require.Len(t, posted, 2, "the endpoint is posted to on each attempt")
	assert.Equal(t, posted[0], posted[1], "the same bytes for the same recipient")
	assert.Equal(t, "hook@example.com", posted[0].recipient)
	assert.Equal(t, severalRecipientsMessage, posted[0].raw)
	require.Len(t, deposited, 2, "the inbox is handed the message on each attempt")
	assert.Equal(t, deposited[0], deposited[1], "the same bytes for the same recipient")
}

// With a limit of one recipient a transaction, each recipient gets a reply
// of its own: the second RCPT TO is answered 452, the standard "send the
// rest in another transaction", and one recipient's failure is no longer the
// other's. How soon the rest arrive is then up to the sender.
func TestSeveralRecipients_ALimitOfOneGivesEachRecipientItsOwnReply(t *testing.T) {
	tr := &transports{}
	tr.fail("ep-hook", true)
	cfg := testConfig()
	cfg.MaxRecipients = 1
	addr := startSeveralRecipients(t, cfg, tr)

	c, err := smtp.Dial(addr)
	require.NoError(t, err)
	defer func() { _ = c.Close() }()
	require.NoError(t, c.Hello("client.test"))

	require.NoError(t, c.Mail("sender@remote.test", nil))
	require.NoError(t, c.Rcpt("forward@example.com", nil))
	err = c.Rcpt("hook@example.com", nil)
	require.Error(t, err)
	assertSMTPCode(t, err, 452)
	w, err := c.Data()
	require.NoError(t, err)
	_, err = io.WriteString(w, severalRecipientsMessage)
	require.NoError(t, err)
	require.NoError(t, w.Close(), "the forwarded recipient is answered for itself")

	// The rest, in a transaction of its own on the same connection.
	require.NoError(t, c.Mail("sender@remote.test", nil))
	require.NoError(t, c.Rcpt("hook@example.com", nil))
	w, err = c.Data()
	require.NoError(t, err)
	_, err = io.WriteString(w, severalRecipientsMessage)
	require.NoError(t, err)
	err = w.Close()
	require.Error(t, err)
	assertSMTPCode(t, err, 554)

	relayed, posted, _ := tr.arrived()
	assert.Equal(t, [][]string{{"x@dest.test"}}, relayed)
	assert.Empty(t, posted)
}
