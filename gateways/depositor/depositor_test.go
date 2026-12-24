package depositor_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"testing"
	"time"

	"filippo.io/age"
	"github.com/mailvault/mailvault/domain/forward"
	"github.com/mailvault/mailvault/domain/inbox"
	"github.com/mailvault/mailvault/gateways/depositor"
	"github.com/mailvault/mailvault/internal/hookpayload"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	marker  = "marker-body-9182"
	rawMail = "From: a@sender.test\r\nTo: main@example.com\r\nSubject: Quarterly numbers\r\n\r\n" + marker + "\r\n"
)

type reply struct {
	stored bool
	err    error
}

// fakeSink records every deposit. replies are keyed by inbox id; an inbox
// with no entry stores successfully.
type fakeSink struct {
	got     []inbox.Deposit
	replies map[string]reply
}

func (f *fakeSink) Deposit(_ context.Context, d inbox.Deposit) (bool, error) {
	f.got = append(f.got, d)
	if r, ok := f.replies[d.InboxID]; ok {
		return r.stored, r.err
	}
	return true, nil
}

func newDepositor(t *testing.T, sink depositor.Sink, max int64, logs io.Writer) *depositor.Depositor {
	t.Helper()
	d, err := depositor.New(depositor.Config{
		Sink:            sink,
		MaxMessageBytes: max,
		Log:             slog.New(slog.NewTextHandler(logs, &slog.HandlerOptions{Level: slog.LevelDebug})),
	})
	require.NoError(t, err)
	return d
}

func newIdentity(t *testing.T) *age.X25519Identity {
	t.Helper()
	id, err := age.GenerateX25519Identity()
	require.NoError(t, err)
	return id
}

func target(inboxID string, id *age.X25519Identity) forward.DepositTarget {
	return forward.DepositTarget{
		Inbox:     forward.Inbox{ID: inboxID, AgeRecipient: id.Recipient().String()},
		Recipient: "main@example.com",
		AddressID: "addr-1",
	}
}

func envelope() forward.PostEnvelope {
	return forward.PostEnvelope{
		MailFrom:   "a@sender.test",
		HeloDomain: "mx.sender.test",
		RemoteIP:   "192.0.2.1",
		Auth:       hookpayload.Authentication{Action: "accept"},
		ReceivedAt: time.Date(2026, 12, 22, 10, 30, 0, 0, time.UTC),
	}
}

func deposit(t *testing.T, d *depositor.Depositor, targets ...forward.DepositTarget) []forward.DepositOutcome {
	t.Helper()
	out, err := d.Deposit(context.Background(), targets, []byte(rawMail), envelope())
	require.NoError(t, err)
	require.Len(t, out, len(targets))
	for i := range targets {
		require.Equal(t, targets[i].Inbox.ID, out[i].InboxID, "outcomes follow the targets' order")
	}
	return out
}

func postError(t *testing.T, err error) *forward.PostError {
	t.Helper()
	var pe *forward.PostError
	require.ErrorAs(t, err, &pe)
	return pe
}

func TestNew_RequiresEveryField(t *testing.T) {
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	for name, cfg := range map[string]depositor.Config{
		"no sink":   {MaxMessageBytes: 1, Log: log},
		"no max":    {Sink: &fakeSink{}, Log: log},
		"no logger": {Sink: &fakeSink{}, MaxMessageBytes: 1},
	} {
		_, err := depositor.New(cfg)
		assert.Error(t, err, name)
	}
}

func TestDeposit_TheSinkGetsCiphertextThatDecryptsToTheJSONPayload(t *testing.T) {
	sink := &fakeSink{}
	id := newIdentity(t)
	tg := target("in-1", id)
	tg.ViaCatchAll = true
	env := envelope()

	out := deposit(t, newDepositor(t, sink, 1<<20, io.Discard), tg)
	require.NoError(t, out[0].Err)
	require.Len(t, sink.got, 1)

	assert.Equal(t, "in-1", sink.got[0].InboxID)
	assert.Equal(t, tg.Recipient, sink.got[0].Recipient)
	ct := sink.got[0].Ciphertext
	assert.True(t, bytes.HasPrefix(ct, []byte("age-encryption.org/v1\n")))
	assert.NotContains(t, string(ct), marker)

	r, err := age.Decrypt(bytes.NewReader(ct), id)
	require.NoError(t, err)
	plain, err := io.ReadAll(r)
	require.NoError(t, err)

	var p struct {
		DeliveryID  string `json:"delivery_id"`
		ReceivedAt  string `json:"received_at"`
		Recipient   string `json:"recipient"`
		ViaCatchAll bool   `json:"via_catch_all"`
		Envelope    struct {
			MailFrom string `json:"mail_from"`
		} `json:"envelope"`
		Message struct {
			Subject string `json:"subject"`
		} `json:"message"`
		Authentication struct {
			Action string `json:"action"`
		} `json:"authentication"`
	}
	require.NoError(t, json.Unmarshal(plain, &p))
	assert.NotEmpty(t, p.DeliveryID)
	assert.Equal(t, tg.Recipient, p.Recipient)
	assert.True(t, p.ViaCatchAll)
	assert.Equal(t, env.MailFrom, p.Envelope.MailFrom)
	assert.Equal(t, env.Auth.Action, p.Authentication.Action)
	assert.Equal(t, "Quarterly numbers", p.Message.Subject)
	assert.Equal(t, env.ReceivedAt.Format(time.RFC3339), p.ReceivedAt)
}

func TestDeposit_UsesTheWebhookIdempotencyKey(t *testing.T) {
	sink := &fakeSink{}
	tg := target("in-1", newIdentity(t))

	deposit(t, newDepositor(t, sink, 1<<20, io.Discard), tg)

	require.Len(t, sink.got, 1)
	assert.Equal(t, hookpayload.IdempotencyKey(tg.Recipient, []byte(rawMail)), sink.got[0].IdempotencyKey)
	assert.Equal(t, envelope().ReceivedAt, sink.got[0].ReceivedAt)
}

func TestDeposit_OversizeIsPermanentAndNeverReachesTheSink(t *testing.T) {
	sink := &fakeSink{}

	out := deposit(t, newDepositor(t, sink, 10, io.Discard), target("in-1", newIdentity(t)))

	pe := postError(t, out[0].Err)
	assert.True(t, pe.Permanent)
	assert.Equal(t, "message exceeds the inbox message limit", pe.Reason)
	assert.Empty(t, sink.got)
}

func TestDeposit_AnUnusableRecipientKeyIsPermanent(t *testing.T) {
	sink := &fakeSink{}
	tg := target("in-1", newIdentity(t))
	tg.Inbox.AgeRecipient = "age1nope"

	out := deposit(t, newDepositor(t, sink, 1<<20, io.Discard), tg)

	pe := postError(t, out[0].Err)
	assert.True(t, pe.Permanent)
	assert.Equal(t, "payload could not be encrypted", pe.Reason)
	assert.Empty(t, sink.got)
}

func TestDeposit_MapsSinkOutcomes(t *testing.T) {
	for _, tc := range []struct {
		name      string
		reply     reply
		reason    string // "" = success
		permanent bool
	}{
		{name: "stored", reply: reply{stored: true}},
		{name: "already stored", reply: reply{stored: false}},
		{name: "full", reply: reply{err: inbox.ErrFull}, reason: "inbox is full"},
		{name: "not found", reply: reply{err: inbox.ErrNotFound}, reason: "inbox not found"},
		{name: "too large", reply: reply{err: fmt.Errorf("%w: 9 bytes", inbox.ErrTooLarge)},
			reason: "message exceeds the inbox message limit", permanent: true},
		{name: "anything else", reply: reply{err: errors.New("boom")}, reason: "inbox storage unavailable"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sink := &fakeSink{replies: map[string]reply{"in-1": tc.reply}}

			out := deposit(t, newDepositor(t, sink, 1<<20, io.Discard), target("in-1", newIdentity(t)))

			if tc.reason == "" {
				assert.NoError(t, out[0].Err)
				return
			}
			pe := postError(t, out[0].Err)
			assert.Equal(t, tc.permanent, pe.Permanent)
			assert.Equal(t, tc.reason, pe.Reason)
		})
	}
}

func TestDeposit_OneFailingTargetDoesNotStopTheOthers(t *testing.T) {
	sink := &fakeSink{replies: map[string]reply{"in-2": {err: inbox.ErrFull}}}
	id := newIdentity(t)
	badKey := target("in-1", id)
	badKey.Inbox.AgeRecipient = "age1nope"

	out := deposit(t, newDepositor(t, sink, 1<<20, io.Discard),
		badKey, target("in-2", id), target("in-3", id))

	assert.Equal(t, "payload could not be encrypted", postError(t, out[0].Err).Reason)
	assert.Equal(t, "inbox is full", postError(t, out[1].Err).Reason)
	assert.NoError(t, out[2].Err)
	require.Len(t, sink.got, 2)
	assert.Equal(t, "in-3", sink.got[1].InboxID)
}

func TestDeposit_NeitherReasonsNorLogsCarryTheRecipient(t *testing.T) {
	const lp = "marker-lp-4471"
	const recipient = lp + "@example.test"
	id := newIdentity(t)
	// A sink error that quotes the recipient, as a careless transport or
	// database error could.
	sink := &fakeSink{replies: map[string]reply{
		"in-1": {err: errors.New("insert failed for " + recipient)},
		"in-2": {err: fmt.Errorf("%w: %s", inbox.ErrFull, recipient)},
		"in-3": {err: fmt.Errorf("%w: %s", inbox.ErrTooLarge, recipient)},
	}}
	var targets []forward.DepositTarget
	for _, inboxID := range []string{"in-1", "in-2", "in-3", "in-4"} {
		tg := target(inboxID, id)
		tg.Recipient = recipient
		targets = append(targets, tg)
	}
	targets[3].Inbox.AgeRecipient = "age1nope"
	var logs bytes.Buffer

	out := deposit(t, newDepositor(t, sink, 1<<20, &logs), targets...)

	for _, o := range out {
		assert.NotContains(t, postError(t, o.Err).Reason, lp)
		assert.NotContains(t, o.Err.Error(), lp)
	}
	require.NotEmpty(t, logs.String(), "the log assertion needs something to look at")
	assert.NotContains(t, logs.String(), lp)
	assert.NotContains(t, logs.String(), marker)
}

// sqlStateError stands in for a database error, which reports its SQLSTATE.
type sqlStateError struct{ code string }

func (e sqlStateError) Error() string    { return "ERROR: detail for user@example.com" }
func (e sqlStateError) SQLState() string { return e.code }

func TestDeposit_LogsASafeCauseForAStorageFailure(t *testing.T) {
	wrap := func(err error) error { return fmt.Errorf("storing for user@example.com: %w", err) }

	for _, tc := range []struct {
		name  string
		err   error
		cause string
	}{
		{"sqlstate", wrap(sqlStateError{code: "57P01"}), "sqlstate_57P01"},
		{"unknown", errors.New("boom user@example.com"), "other"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sink := &fakeSink{replies: map[string]reply{"in-1": {err: tc.err}}}
			var logs bytes.Buffer
			tg := target("in-1", newIdentity(t))

			out := deposit(t, newDepositor(t, sink, 1<<20, &logs), tg)

			assert.Equal(t, "inbox storage unavailable", postError(t, out[0].Err).Reason)
			require.Len(t, sink.got, 1)
			assert.Contains(t, logs.String(), "inbox_id=in-1")
			assert.Contains(t, logs.String(), "cause="+tc.cause+" ")
			assert.Contains(t, logs.String(), fmt.Sprintf("size=%d\n", len(sink.got[0].Ciphertext)))
			assert.NotContains(t, logs.String(), tc.err.Error())
			assert.NotContains(t, logs.String(), "user@example.com")
			assert.NotContains(t, logs.String(), tg.Recipient)
		})
	}
}

func TestDeposit_LogsACauseForAnEncryptFailure(t *testing.T) {
	tg := target("in-1", newIdentity(t))
	tg.Inbox.AgeRecipient = "age1nope"
	var logs bytes.Buffer

	deposit(t, newDepositor(t, &fakeSink{}, 1<<20, &logs), tg)

	assert.Contains(t, logs.String(), "cause=other")
	assert.NotContains(t, logs.String(), "age1nope")
	assert.NotContains(t, logs.String(), "size=", "there is no ciphertext to measure")
}

func TestDeposit_AnOversizePayloadIsRefusedBeforeEncrypting(t *testing.T) {
	sink := &fakeSink{}
	tg := target("in-1", newIdentity(t))
	// Encrypting to this key would fail, so "too large" proves it never ran.
	tg.Inbox.AgeRecipient = "age1nope"

	out := deposit(t, newDepositor(t, sink, 10, io.Discard), tg)

	pe := postError(t, out[0].Err)
	assert.True(t, pe.Permanent)
	assert.Equal(t, "message exceeds the inbox message limit", pe.Reason)
	assert.Empty(t, sink.got)
}

func TestDeposit_TheLimitAppliesToTheCiphertext(t *testing.T) {
	sink := &fakeSink{}
	tg := target("in-1", newIdentity(t))
	deposit(t, newDepositor(t, sink, 1<<20, io.Discard), tg)
	require.Len(t, sink.got, 1)
	size := int64(len(sink.got[0].Ciphertext))

	out := deposit(t, newDepositor(t, sink, size, io.Discard), tg)
	require.NoError(t, out[0].Err, "a ciphertext of exactly the limit is stored")

	// The plaintext still fits here; only the ciphertext is one byte over.
	out = deposit(t, newDepositor(t, sink, size-1, io.Discard), tg)
	assert.Equal(t, "message exceeds the inbox message limit", postError(t, out[0].Err).Reason)
	assert.Len(t, sink.got, 2)
}
