package endpoint

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"
)

// Challenger performs the verification handshake against a URL. The
// transport lives in gateways/poster/http; this package only knows that
// something out there can ask a URL to prove it wants mail.
type Challenger interface {
	// Challenge posts the challenge to url and returns nil only if the
	// endpoint echoed token back with a 2xx.
	Challenge(ctx context.Context, url, token, name string) error
}

// URLChecker screens a URL before it is stored or contacted. Satisfied by
// *egress.Guard.
type URLChecker interface {
	CheckURL(ctx context.Context, rawURL string) error
}

// UseCase implements endpoint management.
type UseCase struct {
	repo              Repository
	ch                Challenger
	urls              URLChecker
	validateRecipient func(string) error
	log               *slog.Logger
	now               func() time.Time // injectable for tests
}

// New builds the use case.
//
// validateRecipient accepts an "age1…" X25519 recipient. The wiring layer
// passes internal/agecrypt's parser: it is a parameter rather than an import
// because domain packages do not depend on internal/ in this repo. Nil
// rejects every recipient, so a build that forgets to wire it fails closed
// rather than storing keys nobody checked.
func New(repo Repository, ch Challenger, urls URLChecker, validateRecipient func(string) error, log *slog.Logger) *UseCase {
	return &UseCase{repo: repo, ch: ch, urls: urls, validateRecipient: validateRecipient, log: log, now: time.Now}
}

// Input is the mutable configuration of an endpoint.
type Input struct {
	Name         string
	URL          string
	AgeRecipient string
	Encrypt      bool
	Format       string
}

// newToken mints a verification token: 32 random bytes, hex, 64 characters,
// which is exactly what the verify_token column holds.
func newToken() (string, error) {
	var b [32]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("endpoint: generating verification token: %w", err)
	}
	return hex.EncodeToString(b[:]), nil
}

// validName accepts what a person types as an identifier and a shell passes
// without quoting: letters, digits, hyphen, underscore.
func validName(name string) bool {
	if name == "" || len(name) > 64 {
		return false
	}
	for _, r := range name {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '-', r == '_':
		default:
			return false
		}
	}
	return true
}

// normalize validates in and returns the values to store.
func (uc *UseCase) normalize(ctx context.Context, in Input) (Input, error) {
	in.Name = strings.TrimSpace(in.Name)
	in.URL = strings.TrimSpace(in.URL)
	in.AgeRecipient = strings.TrimSpace(in.AgeRecipient)

	if !validName(in.Name) {
		return Input{}, fmt.Errorf("%w: %q (letters, digits, - and _, up to 64 characters)", ErrInvalidName, in.Name)
	}
	if in.Format == "" {
		in.Format = FormatJSON
	}
	if in.Format != FormatRaw && in.Format != FormatJSON {
		return Input{}, fmt.Errorf("%w: %q (want %q or %q)", ErrInvalidFormat, in.Format, FormatRaw, FormatJSON)
	}
	if err := uc.urls.CheckURL(ctx, in.URL); err != nil {
		return Input{}, fmt.Errorf("%w: %v", ErrInvalidURL, err)
	}

	if !in.Encrypt {
		// A key that would not be used is refused, not dropped: whoever
		// sent one expects the payload to be encrypted to it.
		if in.AgeRecipient != "" {
			return Input{}, ErrKeyUnused
		}
		return in, nil
	}
	if in.AgeRecipient == "" {
		return Input{}, ErrKeyRequired
	}
	if uc.validateRecipient == nil {
		return Input{}, fmt.Errorf("%w: age recipient validation is not wired", ErrInvalidRecipient)
	}
	if err := uc.validateRecipient(in.AgeRecipient); err != nil {
		return Input{}, fmt.Errorf("%w: %v", ErrInvalidRecipient, err)
	}
	return in, nil
}

// Add creates an endpoint and immediately attempts the verification
// handshake.
//
// A failed handshake is NOT a failed Add. The endpoint is stored pending and
// the caller can retry with Verify: refusing to create it would make a
// transient outage at the customer's end indistinguishable from a typo, and
// would throw away the row they just configured.
func (uc *UseCase) Add(ctx context.Context, userID string, in Input) (Endpoint, error) {
	in, err := uc.normalize(ctx, in)
	if err != nil {
		return Endpoint{}, err
	}
	token, err := newToken()
	if err != nil {
		return Endpoint{}, err
	}

	created, err := uc.repo.Create(ctx, Endpoint{
		UserID:       userID,
		Name:         in.Name,
		URL:          in.URL,
		AgeRecipient: in.AgeRecipient,
		Encrypt:      in.Encrypt,
		Format:       in.Format,
		State:        StatePending,
		VerifyToken:  token,
	})
	if err != nil {
		return Endpoint{}, err
	}

	if err := uc.challenge(ctx, created); err != nil {
		// Logged at info, not error: an endpoint that is not up yet is an
		// ordinary state, not a fault of this server. No URL is logged.
		uc.log.InfoContext(ctx, "endpoint created unverified", slog.String("endpoint_id", created.ID))
		return created, nil
	}
	return uc.markVerifiedOrPending(ctx, created)
}

// Update replaces the mutable configuration. Changing the URL resets
// verification and mints a new token, because the proof was about the old
// URL; changing the key or the format does not.
//
// ifVersion, unless zero, is the Endpoint.Version the caller's edit was
// based on: if the endpoint has been edited since, nothing is written and
// the result is ErrVersionMismatch. A caller that read an endpoint, changed
// one field and sends the whole configuration back should pass it, or it
// silently undoes whatever was edited in between.
func (uc *UseCase) Update(ctx context.Context, userID, id string, in Input, ifVersion int64) (Endpoint, error) {
	existing, err := uc.repo.Get(ctx, userID, id)
	if err != nil {
		return Endpoint{}, err
	}
	in.Name = existing.Name // renaming is not supported; Add a new one
	in, err = uc.normalize(ctx, in)
	if err != nil {
		return Endpoint{}, err
	}

	// Minted whether or not this edit turns out to move the endpoint. That
	// is not decided here by comparing in.URL with existing.URL: existing
	// was read before a URL check that can take seconds, and the repository
	// decides against the row it actually writes.
	token, err := newToken()
	if err != nil {
		return Endpoint{}, err
	}
	updated, err := uc.repo.Update(ctx, userID, id, Change{
		URL:          in.URL,
		AgeRecipient: in.AgeRecipient,
		Encrypt:      in.Encrypt,
		Format:       in.Format,
		Token:        token,
		IfVersion:    ifVersion,
	})
	if err != nil {
		return Endpoint{}, err
	}
	// The repository stored the new token exactly when the URL changed.
	if updated.VerifyToken != token {
		return updated, nil
	}
	if err := uc.challenge(ctx, updated); err != nil {
		return updated, nil
	}
	return uc.markVerifiedOrPending(ctx, updated)
}

// Verify re-runs the handshake on demand. Unlike Add it reports failure:
// the caller asked explicitly, and needs to be told what went wrong. That
// includes ErrVerificationStale, when the URL was changed while the
// handshake ran: the endpoint is still pending, and saying otherwise would
// be reporting a proof nobody gave.
func (uc *UseCase) Verify(ctx context.Context, userID, id string) (Endpoint, error) {
	e, err := uc.repo.Get(ctx, userID, id)
	if err != nil {
		return Endpoint{}, err
	}
	// Re-screened at verify time as well as at add time: DNS moves.
	if err := uc.urls.CheckURL(ctx, e.URL); err != nil {
		return Endpoint{}, fmt.Errorf("%w: %v", ErrInvalidURL, err)
	}
	if err := uc.challenge(ctx, e); err != nil {
		return Endpoint{}, fmt.Errorf("%w: %v", ErrNotVerified, err)
	}
	return uc.markVerified(ctx, e)
}

func (uc *UseCase) challenge(ctx context.Context, e Endpoint) error {
	return uc.ch.Challenge(ctx, e.URL, e.VerifyToken, e.Name)
}

// markVerified records a successful handshake. e must be the endpoint as it
// was read before the challenge went out: its URL and token are what the
// handshake proved, and the repository approves nothing else.
func (uc *UseCase) markVerified(ctx context.Context, e Endpoint) (Endpoint, error) {
	at := uc.now().UTC()
	if err := uc.repo.MarkVerified(ctx, e.ID, e.URL, e.VerifyToken, at); err != nil {
		return Endpoint{}, err
	}
	e.State, e.VerifiedAt = StateVerified, &at
	return e, nil
}

// markVerifiedOrPending is markVerified for Add and Update, whose handshake
// is a convenience on top of a write that already succeeded. A handshake
// overtaken by a later edit is treated like one that was refused: the
// caller gets the pending endpoint it wrote, not an error.
func (uc *UseCase) markVerifiedOrPending(ctx context.Context, pending Endpoint) (Endpoint, error) {
	verified, err := uc.markVerified(ctx, pending)
	if errors.Is(err, ErrVerificationStale) {
		uc.log.InfoContext(ctx, "endpoint changed during verification", slog.String("endpoint_id", pending.ID))
		return pending, nil
	}
	return verified, err
}

// List returns the caller's endpoints that q selects, oldest first: see
// Query. A user may own any number of them, so there is no listing without
// a limit.
func (uc *UseCase) List(ctx context.Context, userID string, q Query) ([]Endpoint, error) {
	return uc.repo.List(ctx, userID, q)
}

// Get returns one endpoint by id.
func (uc *UseCase) Get(ctx context.Context, userID, id string) (Endpoint, error) {
	return uc.repo.Get(ctx, userID, id)
}

// GetByName returns one endpoint by its name, which is how a client finds
// one without reading the list.
func (uc *UseCase) GetByName(ctx context.Context, userID, name string) (Endpoint, error) {
	return uc.repo.GetByName(ctx, userID, name)
}

// Delete removes an endpoint. Its address attachments go with it, by
// ON DELETE CASCADE — an address left attached to nothing keeps forwarding,
// and one with no destinations either is what routing.ErrNoSinks prevents
// from being created in the first place.
func (uc *UseCase) Delete(ctx context.Context, userID, id string) error {
	return uc.repo.Delete(ctx, userID, id)
}
