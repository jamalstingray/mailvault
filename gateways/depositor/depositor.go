// Package depositor implements forward.Depositor: it builds a payload,
// encrypts it to the inbox's key and hands the ciphertext to a sink.
//
// Mail in an inbox is stored encrypted to a key only its owner holds; we
// cannot decrypt what we store. The plaintext payload never leaves this
// package: a sink only ever sees ciphertext.
//
// It performs no retries. A failed deposit becomes a temporary outcome, the
// SMTP transaction answers 451, and the sending MTA retries.
package depositor

import (
	"context"
	"errors"
	"log/slog"

	"github.com/mailvault/mailvault/domain/forward"
	"github.com/mailvault/mailvault/domain/inbox"
	"github.com/mailvault/mailvault/internal/agecrypt"
	"github.com/mailvault/mailvault/internal/hookpayload"
	"github.com/mailvault/mailvault/internal/safecause"
)

// Sink is where ciphertext goes. *inbox.UseCase satisfies it in the all role,
// *resolverapi.Client in the smtp role.
type Sink interface {
	Deposit(ctx context.Context, d inbox.Deposit) (stored bool, err error)
}

var (
	_ forward.Depositor = (*Depositor)(nil)
	_ Sink              = (*inbox.UseCase)(nil)
)

// Config configures a Depositor.
type Config struct {
	Sink            Sink
	MaxMessageBytes int64
	Log             *slog.Logger
}

// Depositor stores messages in inboxes.
type Depositor struct {
	cfg Config
}

// New validates cfg and builds the depositor.
func New(cfg Config) (*Depositor, error) {
	if cfg.Sink == nil {
		return nil, errors.New("depositor: sink is required")
	}
	if cfg.MaxMessageBytes <= 0 {
		return nil, errors.New("depositor: max message bytes must be positive")
	}
	if cfg.Log == nil {
		return nil, errors.New("depositor: logger is required")
	}
	return &Depositor{cfg: cfg}, nil
}

// Deposit stores raw for every target, in order, one attempt each.
//
// The returned error is always nil: every fault is reported per target in
// DepositOutcome.Err, so one failing inbox does not stop the others.
func (d *Depositor) Deposit(ctx context.Context, targets []forward.DepositTarget, raw []byte, env forward.PostEnvelope) ([]forward.DepositOutcome, error) {
	out := make([]forward.DepositOutcome, 0, len(targets))
	for _, t := range targets {
		o := forward.DepositOutcome{InboxID: t.Inbox.ID}
		// Assigned only on failure: a nil *PostError stored in Err would not
		// compare equal to nil.
		if f := d.depositOne(ctx, t, raw, env); f != nil {
			d.logFailure(ctx, t.Inbox.ID, f)
			o.Err = f.outcome
		}
		out = append(out, o)
	}
	return out, nil
}

// failure is one target's failed deposit: what the caller is told, and what
// only the log gets.
type failure struct {
	outcome *forward.PostError
	cause   error // the underlying error; nil when this package decided alone
	size    int   // of the ciphertext; 0 when there is none
}

// logFailure logs f. The underlying error may quote the recipient, so only
// its classification is logged.
func (d *Depositor) logFailure(ctx context.Context, inboxID string, f *failure) {
	attrs := []slog.Attr{
		slog.String("inbox_id", inboxID),
		slog.String("reason", f.outcome.Reason),
	}
	if f.cause != nil {
		attrs = append(attrs, slog.String("cause", safecause.Label(f.cause)))
	}
	if f.size > 0 {
		attrs = append(attrs, slog.Int("size", f.size))
	}
	d.cfg.Log.LogAttrs(ctx, slog.LevelWarn, "inbox deposit failed", attrs...)
}

// depositOne stores raw for a single target.
func (d *Depositor) depositOne(ctx context.Context, t forward.DepositTarget, raw []byte, env forward.PostEnvelope) *failure {
	// Permanent on purpose: the sender gets a bounce it can see, rather than
	// days of silent 451s for a message that will never fit.
	tooLarge := &forward.PostError{Permanent: true, Reason: "message exceeds the inbox message limit"}
	// The limit is on the ciphertext, which is always longer than the
	// message: the payload carries it in base64. A message already over the
	// limit is refused here, on its own length, before a payload several
	// times its size is built only to be measured.
	if int64(len(raw)) > d.cfg.MaxMessageBytes {
		return &failure{outcome: tooLarge}
	}

	body, _, err := hookpayload.Build(hookpayload.FormatJSON, hookpayload.Input{
		DeliveryID:        hookpayload.NewDeliveryID(),
		Recipient:         t.Recipient,
		ViaCatchAll:       t.ViaCatchAll,
		ReceivedAt:        env.ReceivedAt,
		MailFrom:          env.MailFrom,
		HeloDomain:        env.HeloDomain,
		RemoteIP:          env.RemoteIP,
		AuthResultsHeader: env.AuthResultsHeader,
		Auth:              env.Auth,
		Raw:               raw,
	})
	if err != nil {
		return &failure{outcome: &forward.PostError{Permanent: true, Reason: "payload could not be built"}, cause: err}
	}

	// Checked twice more: here so an oversize payload is never encrypted,
	// and on the ciphertext, which is longer and is what the limit is about.
	if int64(len(body)) > d.cfg.MaxMessageBytes {
		return &failure{outcome: tooLarge}
	}

	ct, err := agecrypt.Encrypt(body, t.Inbox.AgeRecipient)
	if err != nil {
		return &failure{outcome: &forward.PostError{Permanent: true, Reason: "payload could not be encrypted"}, cause: err}
	}

	if int64(len(ct)) > d.cfg.MaxMessageBytes {
		return &failure{outcome: tooLarge, size: len(ct)}
	}

	// stored=false means an earlier attempt already stored it, which is as
	// good as storing it now.
	_, err = d.cfg.Sink.Deposit(ctx, inbox.Deposit{
		InboxID:        t.Inbox.ID,
		Recipient:      t.Recipient,
		IdempotencyKey: hookpayload.IdempotencyKey(t.Recipient, raw),
		ReceivedAt:     env.ReceivedAt,
		Ciphertext:     ct,
	})
	if err == nil {
		return nil
	}

	f := &failure{cause: err, size: len(ct)}
	switch {
	case errors.Is(err, inbox.ErrTooLarge):
		f.outcome = tooLarge
	case errors.Is(err, inbox.ErrFull):
		f.outcome = &forward.PostError{Reason: "inbox is full"}
	case errors.Is(err, inbox.ErrNotFound):
		// Temporary: the inbox was deleted between RCPT and DATA, and the
		// sender's retry is resolved afresh.
		f.outcome = &forward.PostError{Reason: "inbox not found"}
	default:
		f.outcome = &forward.PostError{Reason: "inbox storage unavailable"}
	}
	return f
}
