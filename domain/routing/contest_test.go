package routing

import (
	"context"
	"io"
	"log/slog"
	"net"
	"slices"
	"sort"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// --- what memRepo needs for the watch on a claim's record -----------------

func (m *memRepo) VerifiedDomain(_ context.Context, name string) (Domain, error) {
	m.interleave("VerifiedDomain")
	for _, d := range m.domains {
		if d.Name == name && d.Status == StatusVerified {
			return d, nil
		}
	}
	return Domain{}, ErrNotFound
}

func (m *memRepo) RecordTXTCheck(_ context.Context, id string, present bool, at time.Time) error {
	m.interleave("RecordTXTCheck")
	if err := m.failRecord[id]; err != nil {
		return err
	}
	d, ok := m.domains[id]
	if !ok {
		return ErrNotFound
	}
	if d.TXTCheckedAt != nil && at.Before(*d.TXTCheckedAt) {
		return ErrOutdated
	}
	d.TXTCheckedAt = &at
	switch {
	case present:
		d.TXTMissingSince, d.ContestedUntil = nil, nil
	case d.TXTMissingSince == nil:
		d.TXTMissingSince = &at
	}
	m.domains[id] = d
	return nil
}

func (m *memRepo) OpenContest(_ context.Context, id string, until, at time.Time) (time.Time, error) {
	m.interleave("OpenContest")
	d, ok := m.domains[id]
	if !ok || d.Status != StatusVerified {
		return time.Time{}, ErrNotFound
	}
	late := d.TXTCheckedAt != nil && at.Before(*d.TXTCheckedAt)
	if d.ContestedUntil == nil {
		if late {
			return time.Time{}, ErrOutdated
		}
		d.ContestedUntil = &until
	}
	if d.TXTMissingSince == nil {
		d.TXTMissingSince = &at
	}
	if !late {
		d.TXTCheckedAt = &at
	}
	m.domains[id] = d
	return *d.ContestedUntil, nil
}

func (m *memRepo) CloseContest(_ context.Context, id string, until time.Time) error {
	m.interleave("CloseContest")
	d, ok := m.domains[id]
	if !ok || d.ContestedUntil == nil || !d.ContestedUntil.Equal(until) {
		return ErrOutdated
	}
	d.ContestedUntil = nil
	m.domains[id] = d
	return nil
}

func (m *memRepo) SupersedeDomain(_ context.Context, holderID, claimantID string, at time.Time) error {
	m.interleave("SupersedeDomain")
	h, ok := m.domains[holderID]
	c, ok2 := m.domains[claimantID]
	if !ok || !ok2 || h.Status != StatusVerified || h.ContestedUntil == nil || at.Before(*h.ContestedUntil) {
		return ErrDomainTaken
	}
	h.Status, h.VerifiedAt, h.ContestedUntil = StatusSuperseded, nil, nil
	c.Status, c.VerifiedAt, c.TXTCheckedAt = StatusVerified, &at, &at
	c.TXTMissingSince, c.ContestedUntil = nil, nil
	m.domains[holderID], m.domains[claimantID] = h, c
	return nil
}

func (m *memRepo) DomainsToRecheck(_ context.Context, checkedBefore, now time.Time, limit int) ([]Domain, error) {
	var out []Domain
	for _, d := range m.domains {
		if d.Status != StatusVerified {
			continue
		}
		stale := d.TXTCheckedAt == nil || d.TXTCheckedAt.Before(checkedBefore)
		ended := d.ContestedUntil != nil && !now.Before(*d.ContestedUntil)
		if stale || ended {
			out = append(out, d)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	if len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}

func (m *memRepo) OverdueContests(_ context.Context, now time.Time) (int, time.Time, error) {
	var (
		n      int
		oldest time.Time
	)
	for _, d := range m.domains {
		if d.Status != StatusVerified || d.ContestedUntil == nil || now.Before(*d.ContestedUntil) {
			continue
		}
		n++
		if oldest.IsZero() || d.ContestedUntil.Before(oldest) {
			oldest = *d.ContestedUntil
		}
	}
	return n, oldest, nil
}

func (m *memRepo) ClaimantWithRecord(_ context.Context, name string, tokens []string) (Domain, error) {
	m.askedTokens = append(m.askedTokens, tokens)
	var found []Domain
	for _, d := range m.domains {
		if d.Name == name && d.Status != StatusVerified && slices.Contains(tokens, d.VerificationToken) {
			found = append(found, d)
		}
	}
	if len(found) == 0 {
		return Domain{}, ErrNotFound
	}
	sort.Slice(found, func(i, j int) bool {
		if !found[i].CreatedAt.Equal(found[j].CreatedAt) {
			return found[i].CreatedAt.Before(found[j].CreatedAt)
		}
		return found[i].ID < found[j].ID
	})
	return found[0], nil
}

func (m *memRepo) MarkClaim(_ context.Context, id, status string) error {
	d, ok := m.domains[id]
	switch {
	case !ok:
		return ErrNotFound
	case d.Status == StatusVerified:
		return ErrHoldsDomain
	}
	d.Status, d.VerifiedAt = status, nil
	m.domains[id] = d
	return nil
}

// --- a contest, from both sides -------------------------------------------

const window = 72 * time.Hour

var t0 = time.Date(2027, 1, 10, 9, 0, 0, 0, time.UTC)

// contest is two accounts claiming example.com, the first of them verified,
// with a DNS zone and a clock the test moves.
type contest struct {
	m             *memRepo
	dns           *countingDNS
	now           time.Time
	holder, rival Domain
	holderRecord  string
	rivalRecord   string
	holderAddress Address
}

// countingDNS is the zone: the TXT values published at each name, and how
// often each was asked for.
type countingDNS struct {
	records map[string][]string
	err     error
	lookups int
}

func (f *countingDNS) LookupTXT(_ context.Context, name string) ([]string, error) {
	f.lookups++
	if f.err != nil {
		return nil, f.err
	}
	recs, ok := f.records[name]
	if !ok || len(recs) == 0 {
		return nil, &net.DNSError{Err: "no such host", Name: name, IsNotFound: true}
	}
	return recs, nil
}

func (c *contest) uc() *UseCase {
	return New(c.m, c.dns, slog.New(slog.NewTextHandler(io.Discard, nil)),
		WithClock(func() time.Time { return c.now }), WithContestWindow(window), WithRecheckInterval(24*time.Hour))
}

// publish replaces the zone's verification records.
func (c *contest) publish(values ...string) {
	c.dns.records = map[string][]string{TXTName("example.com"): values}
}

func (c *contest) get(t *testing.T, d Domain) Domain {
	t.Helper()
	got, err := c.uc().GetDomain(context.Background(), d.UserID, d.ID)
	require.NoError(t, err)
	return got
}

func newContest(t *testing.T) *contest {
	t.Helper()
	c := &contest{m: newMem(), dns: &countingDNS{}, now: t0}
	ctx := context.Background()

	var err error
	c.holder, err = c.uc().AddDomain(ctx, "holder", "example.com")
	require.NoError(t, err)
	c.rival, err = c.uc().AddDomain(ctx, "rival", "example.com")
	require.NoError(t, err)
	c.holderRecord, c.rivalRecord = TXTValue(c.holder.VerificationToken), TXTValue(c.rival.VerificationToken)

	c.publish(c.holderRecord)
	_, err = c.uc().VerifyDomain(ctx, "holder", c.holder.ID)
	require.NoError(t, err)
	local := "hi"
	c.holderAddress, err = c.uc().AddAddress(ctx, "holder", c.holder.ID, &local, []string{"me@elsewhere.test"}, nil, nil)
	require.NoError(t, err)
	return c
}

// open has the rival prove its record while the holder's is gone.
func (c *contest) open(t *testing.T) time.Time {
	t.Helper()
	c.publish(c.rivalRecord)
	_, err := c.uc().VerifyDomain(context.Background(), "rival", c.rival.ID)
	var contested *ContestedError
	require.ErrorAs(t, err, &contested)
	return contested.Until
}

// A verified domain whose record has gone missing is still the holder's.
// People delete the record once the domain works, and nothing tells them the
// server would mind: taking the domain away for that would stop their mail
// without anyone else having asked for it. The absence is recorded, for the
// holder to see, and nothing else happens.
func TestVerifyDomain_AMissingRecordAloneTakesNothingAway(t *testing.T) {
	c := newContest(t)
	c.publish()

	got, err := c.uc().VerifyDomain(context.Background(), "holder", c.holder.ID)
	require.NoError(t, err)
	assert.Equal(t, StatusVerified, got.Status)
	require.NotNil(t, got.TXTMissingSince)
	assert.Equal(t, t0, *got.TXTMissingSince)
	assert.Nil(t, got.ContestedUntil)

	// Looking again later does not move the date the record went missing.
	c.now = t0.Add(48 * time.Hour)
	got, err = c.uc().VerifyDomain(context.Background(), "holder", c.holder.ID)
	require.NoError(t, err)
	assert.Equal(t, t0, *got.TXTMissingSince)

	// And once it is back, the note is gone.
	c.publish(c.holderRecord)
	got, err = c.uc().VerifyDomain(context.Background(), "holder", c.holder.ID)
	require.NoError(t, err)
	assert.Equal(t, StatusVerified, got.Status)
	assert.Nil(t, got.TXTMissingSince)
}

// Absence is not a claim. An account that has not published its own record
// proves nothing about the domain, whatever state the holder's is in.
func TestVerifyDomain_AClaimWithoutItsOwnRecordOpensNothing(t *testing.T) {
	c := newContest(t)
	c.publish()

	_, err := c.uc().VerifyDomain(context.Background(), "rival", c.rival.ID)
	require.ErrorIs(t, err, ErrVerificationFailed)

	holder := c.get(t, c.holder)
	assert.Equal(t, StatusVerified, holder.Status)
	assert.Nil(t, holder.ContestedUntil)
	assert.Equal(t, StatusFailed, c.get(t, c.rival).Status)
}

// With both records published, DNS vouches for both accounts and the one
// that holds the domain keeps it: whoever controls the zone can take the
// holder's record out.
func TestVerifyDomain_AClaimIsRefusedWhileTheHoldersRecordStands(t *testing.T) {
	c := newContest(t)
	c.publish(c.holderRecord, c.rivalRecord)

	_, err := c.uc().VerifyDomain(context.Background(), "rival", c.rival.ID)
	require.ErrorIs(t, err, ErrDomainTaken)
	assert.NotErrorIs(t, err, ErrDomainContested)

	holder := c.get(t, c.holder)
	assert.Equal(t, StatusVerified, holder.Status)
	assert.Nil(t, holder.ContestedUntil)
	assert.Equal(t, StatusFailed, c.get(t, c.rival).Status)
}

// The rival's record is in the zone and the holder's is not: whoever
// controls the domain now vouches for the rival alone. That opens a contest
// and transfers nothing yet. The answer to the rival says when to come back.
func TestVerifyDomain_AProvenClaimOpensAContestWhenTheHoldersRecordIsGone(t *testing.T) {
	c := newContest(t)
	c.publish(c.rivalRecord)

	_, err := c.uc().VerifyDomain(context.Background(), "rival", c.rival.ID)
	var contested *ContestedError
	require.ErrorAs(t, err, &contested)
	require.ErrorIs(t, err, ErrDomainContested)
	assert.Equal(t, t0.Add(window), contested.Until)

	holder := c.get(t, c.holder)
	assert.Equal(t, StatusVerified, holder.Status, "nothing is transferred when a contest opens")
	require.NotNil(t, holder.ContestedUntil)
	assert.Equal(t, t0.Add(window), *holder.ContestedUntil)
	require.NotNil(t, holder.TXTMissingSince)
	assert.Equal(t, StatusPending, c.get(t, c.rival).Status, "the claim is waiting, not refused")

	// Asking again does not restart the window.
	c.now = t0.Add(10 * time.Hour)
	_, err = c.uc().VerifyDomain(context.Background(), "rival", c.rival.ID)
	require.ErrorAs(t, err, &contested)
	assert.Equal(t, t0.Add(window), contested.Until)
	assert.Equal(t, StatusVerified, c.get(t, c.holder).Status)
}

// The holder ends a contest by putting its record back, whoever looks next.
func TestVerifyDomain_TheHolderEndsAContestByPublishingItsRecordAgain(t *testing.T) {
	for name, look := range map[string]func(c *contest) error{
		"the holder verifies": func(c *contest) error {
			_, err := c.uc().VerifyDomain(context.Background(), "holder", c.holder.ID)
			return err
		},
		"the rival verifies": func(c *contest) error {
			_, err := c.uc().VerifyDomain(context.Background(), "rival", c.rival.ID)
			if assert.ErrorIs(t, err, ErrDomainTaken) {
				return nil
			}
			return err
		},
	} {
		t.Run(name, func(t *testing.T) {
			c := newContest(t)
			c.open(t)

			c.now = t0.Add(5 * time.Hour)
			c.publish(c.holderRecord, c.rivalRecord)
			require.NoError(t, look(c))

			holder := c.get(t, c.holder)
			assert.Equal(t, StatusVerified, holder.Status)
			assert.Nil(t, holder.ContestedUntil)
			assert.Nil(t, holder.TXTMissingSince)
		})
	}
}

// When the window has passed, the rival's record is still there and the
// holder's is still gone, the domain changes hands. Only the claim does:
// what the first account built on the domain stays its own, and the new
// holder starts with nothing on it.
func TestVerifyDomain_AfterTheWindowTheClaimantHoldsTheDomainAndNothingElse(t *testing.T) {
	c := newContest(t)
	until := c.open(t)

	c.now = until.Add(-time.Second)
	_, err := c.uc().VerifyDomain(context.Background(), "rival", c.rival.ID)
	require.ErrorIs(t, err, ErrDomainContested, "not a second before the window ends")
	require.Equal(t, StatusVerified, c.get(t, c.holder).Status)

	c.now = until
	got, err := c.uc().VerifyDomain(context.Background(), "rival", c.rival.ID)
	require.NoError(t, err)
	assert.Equal(t, StatusVerified, got.Status)
	require.NotNil(t, got.VerifiedAt)
	assert.Equal(t, until, *got.VerifiedAt)

	old := c.get(t, c.holder)
	assert.Equal(t, StatusSuperseded, old.Status)
	assert.Nil(t, old.ContestedUntil)
	assert.Nil(t, old.VerifiedAt)

	// The first account's address is still its own, on its own claim.
	a, err := c.uc().GetAddress(context.Background(), "holder", c.holderAddress.ID)
	require.NoError(t, err)
	assert.Equal(t, c.holder.ID, a.DomainID)
	_, err = c.uc().GetAddress(context.Background(), "rival", c.holderAddress.ID)
	assert.ErrorIs(t, err, ErrNotFound)
	theirs, err := c.uc().ListAddresses(context.Background(), "rival", AddressQuery{Limit: 100})
	require.NoError(t, err)
	assert.Empty(t, theirs)
}

// A holder who put the record back in time keeps the domain even if nobody
// looked until after the window.
func TestVerifyDomain_AfterTheWindowAHolderWhoseRecordIsBackKeepsTheDomain(t *testing.T) {
	c := newContest(t)
	until := c.open(t)

	c.now = until.Add(time.Hour)
	c.publish(c.holderRecord, c.rivalRecord)
	_, err := c.uc().VerifyDomain(context.Background(), "rival", c.rival.ID)
	require.ErrorIs(t, err, ErrDomainTaken)

	holder := c.get(t, c.holder)
	assert.Equal(t, StatusVerified, holder.Status)
	assert.Nil(t, holder.ContestedUntil)
}

// A resolver that cannot answer says nothing about either record, so it
// decides nothing: not at the opening of a contest and not at its end.
func TestVerifyDomain_ADNSFailureDecidesNothingInAContest(t *testing.T) {
	c := newContest(t)
	c.publish(c.rivalRecord)
	c.dns.err = &net.DNSError{Err: "timeout", IsTimeout: true, IsTemporary: true}

	_, err := c.uc().VerifyDomain(context.Background(), "rival", c.rival.ID)
	require.ErrorIs(t, err, ErrDNSUnavailable)
	assert.Nil(t, c.get(t, c.holder).ContestedUntil)

	c.dns.err = nil
	until := c.open(t)
	c.now = until.Add(time.Hour)
	c.dns.err = &net.DNSError{Err: "server misbehaving", IsTemporary: true}
	_, err = c.uc().VerifyDomain(context.Background(), "rival", c.rival.ID)
	require.ErrorIs(t, err, ErrDNSUnavailable)
	holder := c.get(t, c.holder)
	assert.Equal(t, StatusVerified, holder.Status)
	assert.NotNil(t, holder.ContestedUntil)
}

// The rules are the same for whoever holds the domain: the account that
// lost it can win it back the way it was lost.
func TestVerifyDomain_ASupersededClaimCanContestInItsTurn(t *testing.T) {
	c := newContest(t)
	until := c.open(t)
	c.now = until
	_, err := c.uc().VerifyDomain(context.Background(), "rival", c.rival.ID)
	require.NoError(t, err)

	c.publish(c.holderRecord)
	_, err = c.uc().VerifyDomain(context.Background(), "holder", c.holder.ID)
	var contested *ContestedError
	require.ErrorAs(t, err, &contested)
	assert.Equal(t, until.Add(window), contested.Until)
	assert.Equal(t, StatusVerified, c.get(t, c.rival).Status)
}

// "superseded" tells an account what happened to a domain it used to hold.
// Asking again without having done anything about it must not rewrite that
// into "failed", which reads as a record that was never found; nor must
// being refused because the new holder's record stands.
func TestVerifyDomain_ASupersededClaimStaysSupersededUntilItContests(t *testing.T) {
	c := newContest(t)
	until := c.open(t)
	c.now = until
	_, err := c.uc().VerifyDomain(context.Background(), "rival", c.rival.ID)
	require.NoError(t, err)
	require.Equal(t, StatusSuperseded, c.get(t, c.holder).Status)

	// Its record is still missing.
	_, err = c.uc().VerifyDomain(context.Background(), "holder", c.holder.ID)
	require.ErrorIs(t, err, ErrVerificationFailed)
	assert.Equal(t, StatusSuperseded, c.get(t, c.holder).Status)

	// Its record is back, beside the new holder's.
	c.publish(c.holderRecord, c.rivalRecord)
	_, err = c.uc().VerifyDomain(context.Background(), "holder", c.holder.ID)
	require.ErrorIs(t, err, ErrDomainTaken)
	assert.Equal(t, StatusSuperseded, c.get(t, c.holder).Status)
}

// The recheck job and the claimant's own request can settle the same contest
// in the same instant. Whichever writes second finds the holder already
// gone. For the request that is not a refusal: the claim it is asking about
// is the one that now holds the domain, and writing "failed" over it would
// leave the domain with nobody.
func TestVerifyDomain_AContestTheJobSettledFirstIsNotUndoneByTheRequest(t *testing.T) {
	for _, call := range []string{
		"SupersedeDomain", // the job wins the race at the last step
		"VerifiedDomain",  // the job is done before the request looks for the holder
	} {
		t.Run("the job got there before "+call, func(t *testing.T) {
			c := newContest(t)
			until := c.open(t)
			c.now = until
			c.m.meanwhile = map[string]func(){call: func() {
				require.NoError(t, c.m.SupersedeDomain(context.Background(), c.holder.ID, c.rival.ID, until))
			}}

			got, err := c.uc().VerifyDomain(context.Background(), "rival", c.rival.ID)

			require.NoError(t, err)
			assert.Equal(t, StatusVerified, got.Status)
			assert.Equal(t, StatusVerified, c.get(t, c.rival).Status)
			assert.Equal(t, StatusSuperseded, c.get(t, c.holder).Status)
		})
	}
}

// The same race with the request arriving while the contest is still open:
// it must not park as "pending" a claim that came to hold the domain.
func TestVerifyDomain_AClaimThatCameToHoldTheDomainIsNotParked(t *testing.T) {
	c := newContest(t)
	until := c.open(t)
	c.now = until.Add(-time.Nanosecond)
	c.m.meanwhile = map[string]func(){"OpenContest": func() {
		require.NoError(t, c.m.SupersedeDomain(context.Background(), c.holder.ID, c.rival.ID, until))
	}}

	got, err := c.uc().VerifyDomain(context.Background(), "rival", c.rival.ID)

	require.NoError(t, err, "not a 404 for a holder that is no longer one")
	assert.Equal(t, StatusVerified, got.Status)
	assert.Equal(t, StatusVerified, c.get(t, c.rival).Status)
}

// The same for a claim read as "superseded": the job can hand the domain
// back to it directly, since it is the oldest claim whose record is
// published. Its own request, arriving in that instant, must answer with the
// domain and not with a refusal.
func TestVerifyDomain_ASupersededClaimThatJustGotTheDomainBackIsToldSo(t *testing.T) {
	c := newContest(t)
	until := c.open(t)
	c.now = until
	_, err := c.uc().VerifyDomain(context.Background(), "rival", c.rival.ID)
	require.NoError(t, err)
	require.Equal(t, StatusSuperseded, c.get(t, c.holder).Status)

	// The rival is contested in its turn, and that contest has run out.
	again := until.Add(window)
	_, err = c.m.OpenContest(context.Background(), c.rival.ID, again, until)
	require.NoError(t, err)
	c.now = again
	c.publish(c.holderRecord)
	c.m.meanwhile = map[string]func(){"VerifiedDomain": func() {
		require.NoError(t, c.m.SupersedeDomain(context.Background(), c.rival.ID, c.holder.ID, again))
	}}

	got, err := c.uc().VerifyDomain(context.Background(), "holder", c.holder.ID)

	require.NoError(t, err)
	assert.Equal(t, StatusVerified, got.Status)
}

// A claimant's answer ("the holder's record is gone") can be overtaken too:
// the holder's record is found by a later look before the claimant's request
// writes. No contest opens on the older answer. The request asks again, and
// answers from what DNS says now.
func TestVerifyDomain_AnAnswerOvertakenByALaterLookOpensNoContest(t *testing.T) {
	c := newContest(t)
	c.publish(c.rivalRecord)
	c.dns.lookups = 0
	c.m.meanwhile = map[string]func(){"OpenContest": func() {
		c.now = c.now.Add(time.Minute)
		c.publish(c.holderRecord, c.rivalRecord)
		_, err := c.uc().VerifyDomain(context.Background(), "holder", c.holder.ID)
		require.NoError(t, err)
	}}

	_, err := c.uc().VerifyDomain(context.Background(), "rival", c.rival.ID)

	require.ErrorIs(t, err, ErrDomainTaken, "both records are published now: the holder keeps the domain")
	holder := c.get(t, c.holder)
	assert.Nil(t, holder.ContestedUntil)
	assert.Nil(t, holder.TXTMissingSince)
	assert.Equal(t, 3, c.dns.lookups, "the rival's, the holder's, and the rival's again")
}

// A contest that is open is joined whatever the age of the answer: joining
// changes nothing about it, and refusing would tell a claimant whose record
// is published that it is not.
func TestVerifyDomain_AnOlderAnswerStillJoinsAnOpenContest(t *testing.T) {
	c := newContest(t)
	c.publish(c.rivalRecord)
	var until time.Time
	c.m.meanwhile = map[string]func(){"OpenContest": func() {
		c.now = c.now.Add(time.Minute)
		var err error
		until, err = c.m.OpenContest(context.Background(), c.holder.ID, c.now.Add(window), c.now)
		require.NoError(t, err)
		c.now = c.now.Add(-time.Minute)
	}}

	_, err := c.uc().VerifyDomain(context.Background(), "rival", c.rival.ID)

	var contested *ContestedError
	require.ErrorAs(t, err, &contested)
	assert.Equal(t, until, contested.Until)
	assert.Equal(t, t0.Add(time.Minute), *c.get(t, c.holder).TXTCheckedAt, "the date of the last look does not go back")
}
