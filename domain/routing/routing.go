// Package routing holds the business logic for domains and aliases: adding
// a domain and issuing its verification token, checking that token against
// DNS, and managing the addresses (aliases and catch-alls) that route mail
// to their destinations.
//
// The package knows nothing about HTTP and nothing about SQL. The protocol
// layer (app/api) translates these errors into HTTP responses; the gateway
// layer (gateways/repository/pg) implements Repository, and the outbound DNS
// resolver implements DNSVerifier. This mirrors domain/forward and
// domain/account: a data provider or transport can change without touching
// this package.
package routing

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"log/slog"
	"time"

	"github.com/mailvault/mailvault/internal/mailaddr"
)

// Domain verification statuses.
const (
	StatusPending  = "pending"
	StatusVerified = "verified"
	StatusFailed   = "failed"
	// StatusSuperseded is a claim that held the domain until another
	// account proved its own record while this one's was gone. It routes no
	// mail. Everything the account built on it is still the account's.
	StatusSuperseded = "superseded"
)

// The defaults for how a verified claim is watched. See WithContestWindow
// and WithRecheckInterval.
const (
	DefaultContestWindow   = 72 * time.Hour
	DefaultRecheckInterval = 24 * time.Hour
)

// MaxDestinations bounds how many destinations a single address may fan out
// to. It exists to keep one alias from becoming an amplifying relay.
const MaxDestinations = 10

// MaxEndpoints bounds how many HTTP endpoints a single address may post to,
// the way MaxDestinations bounds its forwarding fan-out.
//
// Deliberately not a reference to endpoint.MaxPerAddress: domain packages in
// this repo do not import one another, and one shared integer is not worth
// coupling routing to endpoint's lifecycle. Keep the two values equal.
const MaxEndpoints = 3

// tokenBytes is the size of the random verification token, before hex
// encoding doubles it to 64 characters.
const tokenBytes = 32

// Domain is a domain a user has claimed and is proving ownership of via a
// DNS TXT record.
type Domain struct {
	ID                string
	UserID            string
	Name              string
	Status            string
	VerificationToken string
	VerifiedAt        *time.Time
	// TXTCheckedAt is when the server last got an answer about this claim's
	// TXT record, and TXTMissingSince the first of the answers since then
	// that did not hold it; nil while the record is there. Only a verified
	// claim is watched. A missing record takes nothing away on its own.
	TXTCheckedAt    *time.Time
	TXTMissingSince *time.Time
	// ContestedUntil is set on a verified claim while another account has
	// proved its own record and this one's is gone. No mail is delivered
	// for the domain until the contest is settled, which cannot happen
	// before this time.
	ContestedUntil *time.Time
	CreatedAt      time.Time
	UpdatedAt      time.Time
}

// Address is one alias or catch-all under a Domain, forwarding to one or
// more Destinations.
type Address struct {
	ID       string
	DomainID string
	Domain   string // domain name, for validation and API output
	// LocalPart is nil for a catch-all, which matches every local part not
	// otherwise claimed by a specific alias on the same domain.
	LocalPart    *string
	Destinations []string
	// EndpointIDs are the HTTP endpoints this address also delivers to.
	EndpointIDs []string
	// InboxID is the inbox this address also stores mail in; nil is no inbox.
	InboxID *string
	Enabled bool
	// Version counts edits: it starts at 1 and every UpdateAddress advances
	// it, so a caller can tell whether the address it read is still the
	// address that is stored.
	Version   int64
	CreatedAt time.Time
	UpdatedAt time.Time
}

// AddressQuery selects some of a user's addresses and says how many to
// return. The zero value of a filter leaves it out.
//
// Addresses are listed oldest first. Many can share one creation time, every
// alias written by one transaction does, so the id breaks the tie: each
// address has exactly one place in the list, and that place never moves.
// That is what makes After safe to resume from. Reading a list a page at a
// time returns every address that existed throughout exactly once, whatever
// was added or deleted meanwhile.
type AddressQuery struct {
	// DomainID narrows to one domain.
	DomainID *string
	// LocalPart narrows to the aliases with exactly this local part: one per
	// domain at most.
	LocalPart *string
	// CatchAll narrows to catch-alls when true, to aliases when false.
	CatchAll *bool
	// After is the place of the last address already read; nil starts at
	// the beginning. The address it was taken from need not still exist.
	After *Position
	// Limit is the most addresses to return. It must be positive.
	Limit int
}

// AddressChange is one edit to an address, as UpdateAddress applies it. It
// replaces everything about the address that can be edited: a field left at
// its zero value is written as that, not kept as it was.
type AddressChange struct {
	Destinations []string
	// EndpointIDs are the endpoints the address is to deliver to.
	EndpointIDs []string
	// InboxID is the inbox the address is to store mail in; nil is none.
	InboxID *string
	Enabled bool

	// IfVersion, unless zero, is the Address.Version this edit was based
	// on, and the edit is refused with ErrVersionMismatch if the address
	// has been edited since. Zero applies the edit unconditionally.
	IfVersion int64
}

// Position is a domain's or an address's place in a listing of its kind.
type Position struct {
	CreatedAt time.Time
	ID        string
}

// Position is where a sits in a listing: what a later query passes as After
// to continue from a.
func (a Address) Position() Position {
	return Position{CreatedAt: a.CreatedAt, ID: a.ID}
}

// DomainQuery selects some of a user's claims and says how many to return.
// The zero value of a filter leaves it out.
//
// Claims are listed oldest first, with the id breaking a tie, as addresses
// are and for the same reason: see AddressQuery.
type DomainQuery struct {
	// Name narrows to the claim on exactly this name: one per account at
	// most.
	Name *string
	// After is the place of the last claim already read; nil starts at the
	// beginning. The claim it was taken from need not still exist.
	After *Position
	// Limit is the most claims to return. It must be positive.
	Limit int
}

// Position is where d sits in a listing: what a later query passes as After
// to continue from d.
func (d Domain) Position() Position {
	return Position{CreatedAt: d.CreatedAt, ID: d.ID}
}

// Repository is the persistence this use case needs for domains and
// addresses. Every method that takes a userID enforces ownership itself and
// returns ErrNotFound on any mismatch; the use case never does a separate
// ownership lookup.
type Repository interface {
	CreateDomain(ctx context.Context, userID, name, token string) (Domain, error) // ErrDomainTaken
	// ListDomains returns the claims of userID that q selects, in listing
	// order (see DomainQuery), starting after q.After and at most q.Limit
	// of them. A name or position that names nothing selects nothing.
	ListDomains(ctx context.Context, userID string, q DomainQuery) ([]Domain, error)
	GetDomain(ctx context.Context, userID, id string) (Domain, error) // ErrNotFound
	DeleteDomain(ctx context.Context, userID, id string) error        // ErrNotFound
	SetDomainStatus(ctx context.Context, id, status string, verifiedAt *time.Time) error
	// MarkClaim sets the status of a claim that does not hold its domain,
	// and only of such a claim: for one that is verified it changes nothing
	// and returns ErrHoldsDomain. The check and the write are one
	// statement, because what the caller read may be out of date by the
	// time it writes: a contest can be settled in the claim's favour in
	// between, and "failed" written over that would leave the domain with
	// no holder.
	MarkClaim(ctx context.Context, id, status string) error // ErrHoldsDomain, ErrNotFound
	UserHostsDomain(ctx context.Context, userID, name string) (bool, error)

	// VerifiedDomain returns the claim that holds name, whoever's it is:
	// ErrNotFound when nobody does.
	VerifiedDomain(ctx context.Context, name string) (Domain, error)
	// RecordTXTCheck records an answer about a claim's TXT record, asked
	// for at at. Present, it clears the missing date and ends any contest.
	// Absent, it sets the missing date unless one is already set.
	//
	// An answer asked for before the latest one recorded is not written,
	// whichever it says, and the result is ErrOutdated: the claim has been
	// looked at since, and what was found then stands.
	RecordTXTCheck(ctx context.Context, id string, present bool, at time.Time) error // ErrNotFound, ErrOutdated
	// OpenContest marks the verified claim id as contested until until,
	// unless it already is, and returns the time in force. It also records
	// the record as missing at at, when the answer that found it missing
	// was asked for.
	//
	// It opens nothing on an answer asked for before the latest one
	// recorded: ErrOutdated. Joining a contest that is already open needs
	// no such check, since it changes nothing about it. A claim that does
	// not hold its domain is ErrNotFound.
	OpenContest(ctx context.Context, id string, until, at time.Time) (time.Time, error) // ErrNotFound, ErrOutdated
	// CloseContest ends the contest on claim id that runs until until,
	// without moving the domain. If that is no longer the contest the claim
	// is in (it was settled, or closed and another opened), nothing is
	// written and the result is ErrOutdated.
	CloseContest(ctx context.Context, id string, until time.Time) error // ErrOutdated
	// SupersedeDomain moves the verified claim from holderID to claimantID
	// as one write: the holder becomes StatusSuperseded and the claimant
	// StatusVerified, or neither changes. It returns ErrDomainTaken unless
	// the holder is still verified and its contest ended by at.
	SupersedeDomain(ctx context.Context, holderID, claimantID string, at time.Time) error
	// DomainsToRecheck returns verified claims that are due a look, at most
	// limit: those whose contest ended by now, and those whose record was
	// last checked before checkedBefore or never. Each kind gets half of
	// limit and is picked at random within it, so that neither a pile of
	// contests nor a pile of claims whose lookups keep failing (which stay
	// due) can keep the rest from being looked at.
	DomainsToRecheck(ctx context.Context, checkedBefore, now time.Time, limit int) ([]Domain, error)
	// OverdueContests counts the contests whose window had ended by now and
	// that are still open, and returns when the first of them ended. With
	// none, oldest is the zero time.
	OverdueContests(ctx context.Context, now time.Time) (n int, oldest time.Time, err error)
	// ClaimantWithRecord returns the oldest claim on name that does not
	// hold it and whose verification token is one of tokens: ErrNotFound
	// when there is none. It is asked by token, and not by listing the
	// claims, because anyone can add a claim on any name: a list would
	// have to be cut somewhere, and the one claim that matters could be
	// pushed past the cut.
	ClaimantWithRecord(ctx context.Context, name string, tokens []string) (Domain, error)

	// CreateAddress returns ErrNotFound when domainID is not owned by
	// userID, and ErrAddressTaken when the (domain, local part) pair — or
	// the domain's single catch-all slot — is already occupied. It also
	// returns ErrNotFound when any id in endpointIDs, or inboxID, is not
	// owned by userID: those checks run inside the same write as the rest
	// of the row, which is the only place they cannot be raced.
	CreateAddress(ctx context.Context, userID, domainID string, localPart *string, destinations, endpointIDs []string, inboxID *string) (Address, error)
	// ListAddresses returns the addresses of userID that q selects, in
	// listing order (see AddressQuery), starting after q.After and at most
	// q.Limit of them. A domain or position that names nothing selects
	// nothing; an id that cannot be read as one is ErrNotFound.
	ListAddresses(ctx context.Context, userID string, q AddressQuery) ([]Address, error)
	GetAddress(ctx context.Context, userID, id string) (Address, error) // ErrNotFound
	// UpdateAddress replaces the address wholesale. c.IfVersion, unless
	// zero, must be the stored Version, checked in the same write:
	// ErrNotFound, ErrVersionMismatch.
	UpdateAddress(ctx context.Context, userID, id string, c AddressChange) (Address, error)
	DeleteAddress(ctx context.Context, userID, id string) error // ErrNotFound
}

// DNSVerifier resolves TXT records for domain verification.
type DNSVerifier interface {
	LookupTXT(ctx context.Context, name string) ([]string, error)
}

// UseCase implements domain and address management.
type UseCase struct {
	repo Repository
	dns  DNSVerifier
	log  *slog.Logger

	now             func() time.Time
	contestWindow   time.Duration
	recheckInterval time.Duration
}

// Option adjusts how a UseCase watches verified claims.
type Option func(*UseCase)

// WithContestWindow sets how long a contest lasts before the domain can
// change hands: the time a holder has to put its record back, and the time
// a change in DNS has to reach every resolver.
func WithContestWindow(d time.Duration) Option { return func(uc *UseCase) { uc.contestWindow = d } }

// WithRecheckInterval sets how often RecheckDomains looks at the record of
// a claim nothing else has looked at.
func WithRecheckInterval(d time.Duration) Option {
	return func(uc *UseCase) { uc.recheckInterval = d }
}

// WithClock replaces time.Now, for tests.
func WithClock(now func() time.Time) Option { return func(uc *UseCase) { uc.now = now } }

// New builds a UseCase around repo and dns, logging through log.
func New(repo Repository, dns DNSVerifier, log *slog.Logger, opts ...Option) *UseCase {
	uc := &UseCase{
		repo: repo, dns: dns, log: log,
		now:             time.Now,
		contestWindow:   DefaultContestWindow,
		recheckInterval: DefaultRecheckInterval,
	}
	for _, opt := range opts {
		opt(uc)
	}
	return uc
}

// AddDomain registers name for userID, normalising it and issuing a fresh
// verification token. The domain starts StatusPending; VerifyDomain must
// confirm the TXT record before it can receive mail.
func (uc *UseCase) AddDomain(ctx context.Context, userID, name string) (Domain, error) {
	normalized, err := mailaddr.NormalizeDomain(name)
	if err != nil {
		return Domain{}, fmt.Errorf("%w: %v", ErrInvalidDomain, err)
	}

	token, err := newVerificationToken()
	if err != nil {
		return Domain{}, err
	}

	d, err := uc.repo.CreateDomain(ctx, userID, normalized, token)
	if err != nil {
		return Domain{}, err
	}

	uc.log.InfoContext(ctx, "domain added", "user_id", userID, "domain_id", d.ID)
	return d, nil
}

// newVerificationToken returns a random 64-character hex string.
func newVerificationToken() (string, error) {
	b := make([]byte, tokenBytes)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("generating verification token: %w", err)
	}
	return hex.EncodeToString(b), nil
}

// ListDomains returns the claims of userID that q selects, at most q.Limit
// of them and starting after q.After. See DomainQuery for the order.
//
// q.Name is matched the way a name is stored, so it is normalised here
// exactly as AddDomain normalises one: ErrInvalidDomain for a spelling no
// claim could have.
func (uc *UseCase) ListDomains(ctx context.Context, userID string, q DomainQuery) ([]Domain, error) {
	if q.Name != nil {
		name, err := mailaddr.NormalizeDomain(*q.Name)
		if err != nil {
			return nil, fmt.Errorf("%w: %v", ErrInvalidDomain, err)
		}
		q.Name = &name
	}
	return uc.repo.ListDomains(ctx, userID, q)
}

// GetDomain returns a single domain owned by userID.
func (uc *UseCase) GetDomain(ctx context.Context, userID, id string) (Domain, error) {
	return uc.repo.GetDomain(ctx, userID, id)
}

// DeleteDomain removes a domain owned by userID.
func (uc *UseCase) DeleteDomain(ctx context.Context, userID, id string) error {
	if err := uc.repo.DeleteDomain(ctx, userID, id); err != nil {
		return err
	}
	uc.log.InfoContext(ctx, "domain deleted", "user_id", userID, "domain_id", id)
	return nil
}

// ListAddresses returns the addresses of userID that q selects, at most
// q.Limit of them and starting after q.After. See AddressQuery for the order.
//
// q.LocalPart is matched the way an alias is stored, so it is normalised
// here exactly as AddAddress normalises one: ErrInvalidLocalPart for a
// spelling no alias could have.
func (uc *UseCase) ListAddresses(ctx context.Context, userID string, q AddressQuery) ([]Address, error) {
	if q.LocalPart != nil {
		lp, _, err := normalizeLocalPartAndSelf(q.LocalPart, "")
		if err != nil {
			return nil, err
		}
		q.LocalPart = lp
	}
	return uc.repo.ListAddresses(ctx, userID, q)
}

// GetAddress returns a single address owned by userID.
func (uc *UseCase) GetAddress(ctx context.Context, userID, id string) (Address, error) {
	return uc.repo.GetAddress(ctx, userID, id)
}

// DeleteAddress removes an address owned by userID.
func (uc *UseCase) DeleteAddress(ctx context.Context, userID, id string) error {
	if err := uc.repo.DeleteAddress(ctx, userID, id); err != nil {
		return err
	}
	uc.log.InfoContext(ctx, "address deleted", "user_id", userID, "address_id", id)
	return nil
}
