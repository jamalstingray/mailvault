package pg

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/mailvault/mailvault/domain/forward"
	"github.com/mailvault/mailvault/domain/routing"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// at is a fixed instant, in the precision Postgres keeps.
var at = time.Date(2027, 1, 10, 9, 0, 0, 0, time.UTC)

// heldDomain is example.com claimed by two accounts, the first of them
// verified at `at` with one address on it.
type heldDomain struct {
	repo          *RoutingRepository
	forward       *ForwardRepository
	holder, rival routing.Domain
	holderAddress string
}

func newHeldDomain(t *testing.T, pool *pgxpool.Pool) heldDomain {
	t.Helper()
	ctx := context.Background()
	h := heldDomain{repo: NewRoutingRepository(pool), forward: NewForwardRepository(pool)}

	var err error
	h.holder, err = h.repo.CreateDomain(ctx, insertUser(t, pool, "holder@x.test"), "example.com", "tok-holder")
	require.NoError(t, err)
	h.rival, err = h.repo.CreateDomain(ctx, insertUser(t, pool, "rival@x.test"), "example.com", "tok-rival")
	require.NoError(t, err)
	require.NoError(t, h.repo.SetDomainStatus(ctx, h.holder.ID, routing.StatusVerified, &at))
	require.NoError(t, h.repo.RecordTXTCheck(ctx, h.holder.ID, true, at))
	h.holderAddress = insertAddress(t, pool, h.holder.ID, str("hello"), []string{"me@dest.test"}, true)
	return h
}

func (h heldDomain) get(t *testing.T, d routing.Domain) routing.Domain {
	t.Helper()
	got, err := h.repo.GetDomain(context.Background(), d.UserID, d.ID)
	require.NoError(t, err)
	return got
}

func TestRoutingRepository_VerifiedDomainIsTheHoldersClaim(t *testing.T) {
	if testing.Short() {
		t.Skip("requires docker")
	}
	h := newHeldDomain(t, startPostgresPool(t))
	ctx := context.Background()

	got, err := h.repo.VerifiedDomain(ctx, "example.com")
	require.NoError(t, err)
	assert.Equal(t, h.holder.ID, got.ID)
	assert.Equal(t, "tok-holder", got.VerificationToken)

	_, err = h.repo.VerifiedDomain(ctx, "nobody.test")
	assert.ErrorIs(t, err, routing.ErrNotFound)

}

// The date a record went missing is the first answer without it, and it
// stays that until an answer finds the record again.
func TestRoutingRepository_RecordTXTCheckKeepsTheFirstMissingDate(t *testing.T) {
	if testing.Short() {
		t.Skip("requires docker")
	}
	h := newHeldDomain(t, startPostgresPool(t))
	ctx := context.Background()

	require.NoError(t, h.repo.RecordTXTCheck(ctx, h.holder.ID, false, at.Add(time.Hour)))
	require.NoError(t, h.repo.RecordTXTCheck(ctx, h.holder.ID, false, at.Add(2*time.Hour)))
	got := h.get(t, h.holder)
	require.NotNil(t, got.TXTMissingSince)
	assert.True(t, got.TXTMissingSince.Equal(at.Add(time.Hour)))
	assert.True(t, got.TXTCheckedAt.Equal(at.Add(2*time.Hour)))
	assert.Equal(t, routing.StatusVerified, got.Status)

	require.NoError(t, h.repo.RecordTXTCheck(ctx, h.holder.ID, true, at.Add(3*time.Hour)))
	got = h.get(t, h.holder)
	assert.Nil(t, got.TXTMissingSince)
	assert.True(t, got.TXTCheckedAt.Equal(at.Add(3*time.Hour)))
}

// While a claim is contested no mail is delivered for its domain: not to the
// holder, whose record is gone, and not to anyone else, who holds nothing
// yet. The sender is asked to try again, and the mail waits with it.
func TestRoutingRepository_AContestedDomainDeliversToNobody(t *testing.T) {
	if testing.Short() {
		t.Skip("requires docker")
	}
	h := newHeldDomain(t, startPostgresPool(t))
	ctx := context.Background()

	_, err := h.repo.OpenContest(ctx, h.rival.ID, at.Add(72*time.Hour), at)
	require.ErrorIs(t, err, routing.ErrNotFound, "only the claim that holds the domain can be contested")

	until, err := h.repo.OpenContest(ctx, h.holder.ID, at.Add(72*time.Hour), at)
	require.NoError(t, err)
	assert.True(t, until.Equal(at.Add(72*time.Hour)))

	again, err := h.repo.OpenContest(ctx, h.holder.ID, at.Add(200*time.Hour), at.Add(time.Hour))
	require.NoError(t, err)
	assert.True(t, again.Equal(until), "asking again does not move the end of the window")

	got := h.get(t, h.holder)
	assert.Equal(t, routing.StatusVerified, got.Status)
	assert.True(t, got.ContestedUntil.Equal(until))
	assert.True(t, got.TXTMissingSince.Equal(at))

	_, err = h.forward.ResolveRecipient(ctx, "example.com", "hello")
	require.ErrorIs(t, err, forward.ErrDomainContested)
	_, err = h.forward.ResolveRecipient(ctx, "example.com", "nobody")
	require.ErrorIs(t, err, forward.ErrDomainContested, "not even whether an address exists is answered")

	// The holder's record is found again: the contest is over and its mail flows.
	require.NoError(t, h.repo.RecordTXTCheck(ctx, h.holder.ID, true, at.Add(2*time.Hour)))
	assert.Nil(t, h.get(t, h.holder).ContestedUntil)
	route, err := h.forward.ResolveRecipient(ctx, "example.com", "hello")
	require.NoError(t, err)
	assert.Equal(t, h.holderAddress, route.AddressID)

	// A contest that closes with the record still missing does the same.
	_, err = h.repo.OpenContest(ctx, h.holder.ID, at.Add(80*time.Hour), at.Add(8*time.Hour))
	require.NoError(t, err)
	require.ErrorIs(t, h.repo.CloseContest(ctx, h.holder.ID, at.Add(72*time.Hour)), routing.ErrOutdated,
		"the contest that ran until then is over, and this is another")
	require.NotNil(t, h.get(t, h.holder).ContestedUntil)
	require.NoError(t, h.repo.CloseContest(ctx, h.holder.ID, at.Add(80*time.Hour)))
	got = h.get(t, h.holder)
	assert.Nil(t, got.ContestedUntil)
	assert.NotNil(t, got.TXTMissingSince)
	_, err = h.forward.ResolveRecipient(ctx, "example.com", "hello")
	require.NoError(t, err)
}

// The claim changes hands as one write, and only the claim: the first
// account's address stays on its own row, which no longer routes, and the
// new holder starts with none.
func TestRoutingRepository_SupersedeMovesTheClaimAndNothingElse(t *testing.T) {
	if testing.Short() {
		t.Skip("requires docker")
	}
	pool := startPostgresPool(t)
	h := newHeldDomain(t, pool)
	ctx := context.Background()

	require.ErrorIs(t, h.repo.SupersedeDomain(ctx, h.holder.ID, h.rival.ID, at.Add(100*time.Hour)), routing.ErrDomainTaken,
		"a claim that is not contested is not taken")

	until, err := h.repo.OpenContest(ctx, h.holder.ID, at.Add(72*time.Hour), at)
	require.NoError(t, err)
	require.ErrorIs(t, h.repo.SupersedeDomain(ctx, h.holder.ID, h.rival.ID, until.Add(-time.Second)), routing.ErrDomainTaken,
		"nor one whose window has not ended")
	require.Equal(t, routing.StatusVerified, h.get(t, h.holder).Status)
	require.Equal(t, routing.StatusPending, h.get(t, h.rival).Status)

	require.NoError(t, h.repo.SupersedeDomain(ctx, h.holder.ID, h.rival.ID, until))

	old := h.get(t, h.holder)
	assert.Equal(t, routing.StatusSuperseded, old.Status)
	assert.Nil(t, old.VerifiedAt)
	assert.Nil(t, old.ContestedUntil)
	now := h.get(t, h.rival)
	assert.Equal(t, routing.StatusVerified, now.Status)
	assert.True(t, now.VerifiedAt.Equal(until))
	assert.True(t, now.TXTCheckedAt.Equal(until))
	assert.Nil(t, now.TXTMissingSince)

	holds, err := h.repo.VerifiedDomain(ctx, "example.com")
	require.NoError(t, err)
	assert.Equal(t, h.rival.ID, holds.ID)

	// The address is still the first account's, and no longer receives.
	a, err := h.repo.GetAddress(ctx, h.holder.UserID, h.holderAddress)
	require.NoError(t, err)
	assert.Equal(t, h.holder.ID, a.DomainID)
	_, err = h.repo.GetAddress(ctx, h.rival.UserID, h.holderAddress)
	assert.ErrorIs(t, err, routing.ErrNotFound)
	_, err = h.forward.ResolveRecipient(ctx, "example.com", "hello")
	assert.ErrorIs(t, err, forward.ErrRecipientNotFound, "the new holder has no such address")

	// It cannot be done twice.
	assert.ErrorIs(t, h.repo.SupersedeDomain(ctx, h.holder.ID, h.rival.ID, until.Add(time.Hour)), routing.ErrDomainTaken)
}

func TestRoutingRepository_DomainsToRecheckAreTheHeldOnesThatAreDue(t *testing.T) {
	if testing.Short() {
		t.Skip("requires docker")
	}
	pool := startPostgresPool(t)
	h := newHeldDomain(t, pool)
	ctx := context.Background()
	ids := func(ds []routing.Domain) []string {
		out := make([]string, 0, len(ds))
		for _, d := range ds {
			out = append(out, d.ID)
		}
		return out
	}

	// A second held domain that nothing has ever looked at.
	never, err := h.repo.CreateDomain(ctx, h.holder.UserID, "never.test", "tok-never")
	require.NoError(t, err)
	require.NoError(t, h.repo.SetDomainStatus(ctx, never.ID, routing.StatusVerified, &at))

	// Checked at `at`: not due an hour later with a day's interval; the
	// rival's pending claim on the same name never is.
	due, err := h.repo.DomainsToRecheck(ctx, at.Add(-23*time.Hour), at.Add(time.Hour), 10)
	require.NoError(t, err)
	assert.Equal(t, []string{never.ID}, ids(due))

	due, err = h.repo.DomainsToRecheck(ctx, at.Add(time.Minute), at.Add(24*time.Hour+time.Minute), 10)
	require.NoError(t, err)
	assert.ElementsMatch(t, []string{never.ID, h.holder.ID}, ids(due))

	// A contest that has run its window is due whenever it was last looked
	// at, and comes before the rest when there is room for only one.
	require.NoError(t, h.repo.RecordTXTCheck(ctx, never.ID, true, at))
	until, err := h.repo.OpenContest(ctx, h.holder.ID, at.Add(72*time.Hour), at.Add(71*time.Hour))
	require.NoError(t, err)
	due, err = h.repo.DomainsToRecheck(ctx, at.Add(48*time.Hour), until.Add(-time.Second), 10)
	require.NoError(t, err)
	assert.Equal(t, []string{never.ID}, ids(due), "the contest has not ended and the claim was looked at an hour ago")
	due, err = h.repo.DomainsToRecheck(ctx, at.Add(48*time.Hour), until, 1)
	require.NoError(t, err)
	assert.Equal(t, []string{h.holder.ID}, ids(due))
}

// Stepping down and taking over are one transaction: when the second half
// cannot happen, the first is undone, and the domain is never left with
// nobody holding it.
func TestRoutingRepository_SupersedeWithNobodyToTakeOverLeavesTheHolder(t *testing.T) {
	if testing.Short() {
		t.Skip("requires docker")
	}
	h := newHeldDomain(t, startPostgresPool(t))
	ctx := context.Background()
	until, err := h.repo.OpenContest(ctx, h.holder.ID, at.Add(72*time.Hour), at)
	require.NoError(t, err)

	elsewhere, err := h.repo.CreateDomain(ctx, h.rival.UserID, "elsewhere.test", "tok-elsewhere")
	require.NoError(t, err)

	for name, claimant := range map[string]string{
		"a claim on another name": elsewhere.ID,
		"a claim that is gone":    "00000000-0000-4000-8000-000000000000",
		"not an id at all":        "nope",
	} {
		t.Run(name, func(t *testing.T) {
			require.ErrorIs(t, h.repo.SupersedeDomain(ctx, h.holder.ID, claimant, until), routing.ErrDomainTaken)

			holder := h.get(t, h.holder)
			assert.Equal(t, routing.StatusVerified, holder.Status)
			assert.NotNil(t, holder.ContestedUntil, "the contest is as it was")
			assert.Equal(t, routing.StatusPending, h.get(t, elsewhere).Status)
		})
	}
}

// Two claims whose records are both published when the window ends: the
// recheck job and a request, or two API replicas, can try to settle the same
// contest at once. One of them gets the domain and the other is told it is
// taken; never both, and never neither.
func TestRoutingRepository_TwoClaimsCannotBothTakeAContestedDomain(t *testing.T) {
	if testing.Short() {
		t.Skip("requires docker")
	}
	pool := startPostgresPool(t)
	ctx := context.Background()
	repo := NewRoutingRepository(pool)
	holderUser := insertUser(t, pool, "holder@x.test")
	users := []string{insertUser(t, pool, "one@x.test"), insertUser(t, pool, "two@x.test")}

	for round := range 25 {
		name := fmt.Sprintf("round-%d.test", round)
		holder, err := repo.CreateDomain(ctx, holderUser, name, "tok-holder")
		require.NoError(t, err)
		require.NoError(t, repo.SetDomainStatus(ctx, holder.ID, routing.StatusVerified, &at))
		until, err := repo.OpenContest(ctx, holder.ID, at.Add(time.Hour), at)
		require.NoError(t, err)

		claims := make([]routing.Domain, len(users))
		for i, u := range users {
			claims[i], err = repo.CreateDomain(ctx, u, name, "tok")
			require.NoError(t, err)
		}

		errs := make([]error, len(claims))
		var wg sync.WaitGroup
		start := make(chan struct{})
		for i := range claims {
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-start
				errs[i] = repo.SupersedeDomain(ctx, holder.ID, claims[i].ID, until)
			}()
		}
		close(start)
		wg.Wait()

		won := 0
		for i, err := range errs {
			got, getErr := repo.GetDomain(ctx, claims[i].UserID, claims[i].ID)
			require.NoError(t, getErr)
			if err == nil {
				won++
				require.Equal(t, routing.StatusVerified, got.Status, "round %d", round)
				continue
			}
			require.ErrorIs(t, err, routing.ErrDomainTaken, "round %d", round)
			require.Equal(t, routing.StatusPending, got.Status, "round %d", round)
		}
		require.Equal(t, 1, won, "round %d", round)
		was, err := repo.GetDomain(ctx, holderUser, holder.ID)
		require.NoError(t, err)
		require.Equal(t, routing.StatusSuperseded, was.Status, "round %d", round)
	}
}

// The claim that takes a contested domain is found by the token DNS shows,
// not by going through the claims on the name: anyone can add one of those,
// and a holder who wanted to keep a domain it no longer controls could add
// enough of them to push the real one out of any list.
func TestRoutingRepository_ClaimantWithRecordIsFoundAmongAnyNumberOfClaims(t *testing.T) {
	if testing.Short() {
		t.Skip("requires docker")
	}
	pool := startPostgresPool(t)
	ctx := context.Background()
	repo := NewRoutingRepository(pool)

	holder, err := repo.CreateDomain(ctx, insertUser(t, pool, "holder@x.test"), "example.com", "tok-holder")
	require.NoError(t, err)
	require.NoError(t, repo.SetDomainStatus(ctx, holder.ID, routing.StatusVerified, &at))
	for i := range 150 {
		_, err := repo.CreateDomain(ctx, insertUser(t, pool, fmt.Sprintf("decoy-%d@x.test", i)), "example.com", fmt.Sprintf("tok-decoy-%d", i))
		require.NoError(t, err)
	}
	rival, err := repo.CreateDomain(ctx, insertUser(t, pool, "rival@x.test"), "example.com", "tok-rival")
	require.NoError(t, err)
	later, err := repo.CreateDomain(ctx, insertUser(t, pool, "later@x.test"), "example.com", "tok-later")
	require.NoError(t, err)
	_, err = repo.CreateDomain(ctx, insertUser(t, pool, "elsewhere@x.test"), "elsewhere.test", "tok-elsewhere")
	require.NoError(t, err)

	got, err := repo.ClaimantWithRecord(ctx, "example.com", []string{"tok-unknown", "tok-later", "tok-rival"})
	require.NoError(t, err)
	assert.Equal(t, rival.ID, got.ID, "the older of the two whose record is published")

	got, err = repo.ClaimantWithRecord(ctx, "example.com", []string{"tok-later"})
	require.NoError(t, err)
	assert.Equal(t, later.ID, got.ID)

	for name, tokens := range map[string][]string{
		"nobody's token":     {"tok-unknown"},
		"no record at all":   nil,
		"the holder's token": {"tok-holder"},
		"a token published for a claim on another name": {"tok-elsewhere"},
	} {
		_, err := repo.ClaimantWithRecord(ctx, "example.com", tokens)
		assert.ErrorIs(t, err, routing.ErrNotFound, name)
	}
}

// A request that read a claim as pending may write to it after a contest
// was settled in its favour. The write has to notice, in the statement that
// makes it: "failed" over the new holder would leave the domain with nobody.
func TestRoutingRepository_MarkClaimLeavesAClaimThatHoldsItsDomain(t *testing.T) {
	if testing.Short() {
		t.Skip("requires docker")
	}
	h := newHeldDomain(t, startPostgresPool(t))
	ctx := context.Background()

	require.NoError(t, h.repo.MarkClaim(ctx, h.rival.ID, routing.StatusFailed))
	assert.Equal(t, routing.StatusFailed, h.get(t, h.rival).Status)
	require.NoError(t, h.repo.MarkClaim(ctx, h.rival.ID, routing.StatusPending))
	assert.Equal(t, routing.StatusPending, h.get(t, h.rival).Status)

	for _, status := range []string{routing.StatusFailed, routing.StatusPending, routing.StatusSuperseded} {
		require.ErrorIs(t, h.repo.MarkClaim(ctx, h.holder.ID, status), routing.ErrHoldsDomain, status)
	}
	holder := h.get(t, h.holder)
	assert.Equal(t, routing.StatusVerified, holder.Status)
	assert.NotNil(t, holder.VerifiedAt)

	assert.ErrorIs(t, h.repo.MarkClaim(ctx, "00000000-0000-4000-8000-000000000000", routing.StatusFailed), routing.ErrNotFound)
	assert.ErrorIs(t, h.repo.MarkClaim(ctx, "nope", routing.StatusFailed), routing.ErrNotFound)
	require.Error(t, h.repo.MarkClaim(ctx, h.rival.ID, routing.StatusVerified), "it is not a way to become the holder")
	assert.Equal(t, routing.StatusPending, h.get(t, h.rival).Status)
}

// Contests that have ended and ordinary rechecks share one batch. A claim
// whose lookup fails stays due, so whoever controls the DNS of enough
// domains could otherwise fill every batch with one kind and keep the other
// from ever being looked at.
func TestRoutingRepository_NeitherKindOfDueDomainCrowdsOutTheOther(t *testing.T) {
	if testing.Short() {
		t.Skip("requires docker")
	}
	pool := startPostgresPool(t)
	ctx := context.Background()
	repo := NewRoutingRepository(pool)
	user := insertUser(t, pool, "holder@x.test")
	held := func(name string) routing.Domain {
		d, err := repo.CreateDomain(ctx, user, name, "tok-"+name)
		require.NoError(t, err)
		require.NoError(t, repo.SetDomainStatus(ctx, d.ID, routing.StatusVerified, &at))
		require.NoError(t, repo.RecordTXTCheck(ctx, d.ID, true, at))
		return d
	}
	contested := func(name string) routing.Domain {
		d := held(name)
		_, err := repo.OpenContest(ctx, d.ID, at.Add(time.Hour), at)
		require.NoError(t, err)
		return d
	}
	kinds := func(ds []routing.Domain) (ended, stale int) {
		for _, d := range ds {
			if d.ContestedUntil != nil {
				ended++
			} else {
				stale++
			}
		}
		return ended, stale
	}
	now := at.Add(48 * time.Hour) // every contest has ended, every check is two days old

	for i := range 6 {
		contested(fmt.Sprintf("contested-%d.test", i))
	}
	held("stale.test")
	due, err := repo.DomainsToRecheck(ctx, now.Add(-24*time.Hour), now, 4)
	require.NoError(t, err)
	ended, stale := kinds(due)
	assert.Equal(t, 2, ended, "half the batch")
	assert.Equal(t, 1, stale, "the one ordinary recheck is not pushed out by six contests")

	for i := range 6 {
		held(fmt.Sprintf("stale-%d.test", i))
	}
	due, err = repo.DomainsToRecheck(ctx, now.Add(-24*time.Hour), now, 4)
	require.NoError(t, err)
	ended, stale = kinds(due)
	assert.Equal(t, 2, ended)
	assert.Equal(t, 2, stale)

	// Which ones is a draw each time, so that the same few cannot be the
	// only ones ever looked at.
	seen := map[string]bool{}
	for range 40 {
		due, err := repo.DomainsToRecheck(ctx, now.Add(-24*time.Hour), now, 4)
		require.NoError(t, err)
		for _, d := range due {
			seen[d.ID] = true
		}
	}
	assert.Len(t, seen, 13, "all six contests and all seven ordinary rechecks come up")
}

// The race itself: the job hands a contested domain to a claim while a
// request that read the claim earlier writes "failed" to it. Whichever
// order they land in, the claim ends up holding the domain.
func TestRoutingRepository_AStaleMarkCannotUndoAClaimTakingTheDomain(t *testing.T) {
	if testing.Short() {
		t.Skip("requires docker")
	}
	pool := startPostgresPool(t)
	ctx := context.Background()
	repo := NewRoutingRepository(pool)
	holderUser, rivalUser := insertUser(t, pool, "holder@x.test"), insertUser(t, pool, "rival@x.test")

	for round := range 40 {
		name := fmt.Sprintf("round-%d.test", round)
		holder, err := repo.CreateDomain(ctx, holderUser, name, "tok-holder")
		require.NoError(t, err)
		require.NoError(t, repo.SetDomainStatus(ctx, holder.ID, routing.StatusVerified, &at))
		until, err := repo.OpenContest(ctx, holder.ID, at.Add(time.Hour), at)
		require.NoError(t, err)
		rival, err := repo.CreateDomain(ctx, rivalUser, name, "tok-rival")
		require.NoError(t, err)

		var supersedeErr, markErr error
		var wg sync.WaitGroup
		start := make(chan struct{})
		wg.Add(2)
		go func() {
			defer wg.Done()
			<-start
			supersedeErr = repo.SupersedeDomain(ctx, holder.ID, rival.ID, until)
		}()
		go func() {
			defer wg.Done()
			<-start
			markErr = repo.MarkClaim(ctx, rival.ID, routing.StatusFailed)
		}()
		close(start)
		wg.Wait()

		require.NoError(t, supersedeErr, "round %d", round)
		if markErr != nil {
			require.ErrorIs(t, markErr, routing.ErrHoldsDomain, "round %d", round)
		}
		got, err := repo.GetDomain(ctx, rivalUser, rival.ID)
		require.NoError(t, err)
		require.Equal(t, routing.StatusVerified, got.Status, "round %d: the domain must not be left with nobody", round)
	}
}

// DNS answers come back in any order. Each write about a claim's record
// carries when its answer was asked for, and one asked for before the last
// one recorded is refused whichever it says: it must not end a contest
// opened since, and must not open one on a record that was found since.
func TestRoutingRepository_AnOlderAnswerIsNotWrittenOverALaterOne(t *testing.T) {
	if testing.Short() {
		t.Skip("requires docker")
	}
	h := newHeldDomain(t, startPostgresPool(t))
	ctx := context.Background()
	hour := func(n int) time.Time { return at.Add(time.Duration(n) * time.Hour) }

	// The record was found at hour 2. An answer from hour 1 that it was
	// gone opens no contest and records nothing.
	require.NoError(t, h.repo.RecordTXTCheck(ctx, h.holder.ID, true, hour(2)))
	_, err := h.repo.OpenContest(ctx, h.holder.ID, hour(73), hour(1))
	require.ErrorIs(t, err, routing.ErrOutdated)
	require.ErrorIs(t, h.repo.RecordTXTCheck(ctx, h.holder.ID, false, hour(1)), routing.ErrOutdated)
	got := h.get(t, h.holder)
	assert.Nil(t, got.ContestedUntil)
	assert.Nil(t, got.TXTMissingSince)
	assert.True(t, got.TXTCheckedAt.Equal(hour(2)))

	// A contest opens at hour 3. An answer from hour 1 that the record was
	// there does not end it.
	until, err := h.repo.OpenContest(ctx, h.holder.ID, hour(75), hour(3))
	require.NoError(t, err)
	require.ErrorIs(t, h.repo.RecordTXTCheck(ctx, h.holder.ID, true, hour(1)), routing.ErrOutdated)
	got = h.get(t, h.holder)
	require.NotNil(t, got.ContestedUntil)
	assert.True(t, got.ContestedUntil.Equal(until))
	_, err = h.forward.ResolveRecipient(ctx, "example.com", "hello")
	require.ErrorIs(t, err, forward.ErrDomainContested)

	// Joining the contest that is open is not refused for being late, and
	// does not move the date of the last look back.
	joined, err := h.repo.OpenContest(ctx, h.holder.ID, hour(99), hour(1))
	require.NoError(t, err)
	assert.True(t, joined.Equal(until))
	assert.True(t, h.get(t, h.holder).TXTCheckedAt.Equal(hour(3)))

	// Two answers asked for in the same instant are both written.
	require.NoError(t, h.repo.RecordTXTCheck(ctx, h.holder.ID, false, hour(3)))

	// A claim that is not there is not found, and is not "outdated".
	const nobody = "00000000-0000-0000-0000-000000000000"
	require.ErrorIs(t, h.repo.RecordTXTCheck(ctx, nobody, true, hour(9)), routing.ErrNotFound)
	_, err = h.repo.OpenContest(ctx, nobody, hour(99), hour(9))
	require.ErrorIs(t, err, routing.ErrNotFound)
}

// slowZone is a DNS zone that can hold one answer back: the recheck job's
// lookup, kept waiting while requests go on using the zone.
type slowZone struct {
	mu      sync.Mutex
	records []string
	hold    bool

	asked   chan struct{} // closed when the held lookup has read its answer
	release chan struct{} // closed to let it return
}

func (z *slowZone) publish(records ...string) {
	z.mu.Lock()
	defer z.mu.Unlock()
	z.records = records
}

// holdNext makes the next lookup wait for release after reading its answer.
func (z *slowZone) holdNext() {
	z.mu.Lock()
	defer z.mu.Unlock()
	z.hold = true
}

func (z *slowZone) LookupTXT(ctx context.Context, name string) ([]string, error) {
	z.mu.Lock()
	recs, held := append([]string(nil), z.records...), z.hold
	z.hold = false
	z.mu.Unlock()

	if held {
		close(z.asked)
		select {
		case <-z.release:
		case <-ctx.Done():
		}
	}
	if len(recs) == 0 {
		return nil, &net.DNSError{Err: "no such host", Name: name, IsNotFound: true}
	}
	return recs, nil
}

// testClock is a clock a test moves, read from more than one goroutine.
type testClock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *testClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *testClock) advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}

// The recheck job asks DNS about a contest whose window has run out and is
// kept waiting for the answer. In that time the holder ends the contest and
// the rival opens another. The job's answer, when it comes, is about a
// contest that no longer exists: it must not close the one that does, and
// mail for the domain must go on being held.
func TestRoutingRepository_ARecheckOvertakenByRequestsLeavesTheNewContestOpen(t *testing.T) {
	if testing.Short() {
		t.Skip("requires docker")
	}
	h := newHeldDomain(t, startPostgresPool(t))
	ctx := context.Background()

	const window = 72 * time.Hour
	holderRecord, rivalRecord := routing.TXTValue("tok-holder"), routing.TXTValue("tok-rival")
	clock := &testClock{now: at.Add(time.Hour)}
	zone := &slowZone{asked: make(chan struct{}), release: make(chan struct{})}
	uc := routing.New(h.repo, zone, slog.New(slog.NewTextHandler(io.Discard, nil)),
		routing.WithClock(clock.Now), routing.WithContestWindow(window))

	// The first contest: the rival's record is published, the holder's gone.
	zone.publish(rivalRecord)
	_, err := uc.VerifyDomain(ctx, h.rival.UserID, h.rival.ID)
	var contested *routing.ContestedError
	require.ErrorAs(t, err, &contested)
	first := contested.Until

	// Its window runs out with nobody's record in the zone. The job reads
	// the claim, asks, and is kept waiting with "nobody's" as its answer.
	clock.advance(window)
	zone.publish()
	zone.holdNext()
	done := make(chan error, 1)
	go func() { done <- uc.RecheckDomains(ctx) }()
	<-zone.asked

	// Meanwhile the holder publishes its record and ends the contest...
	clock.advance(time.Minute)
	zone.publish(holderRecord)
	_, err = uc.VerifyDomain(ctx, h.holder.UserID, h.holder.ID)
	require.NoError(t, err)
	require.Nil(t, h.get(t, h.holder).ContestedUntil)

	// ...and loses it again, and the rival opens another.
	clock.advance(time.Minute)
	zone.publish(rivalRecord)
	_, err = uc.VerifyDomain(ctx, h.rival.UserID, h.rival.ID)
	require.ErrorAs(t, err, &contested)
	second := contested.Until
	require.True(t, second.After(first))

	close(zone.release)
	require.NoError(t, <-done)

	holder := h.get(t, h.holder)
	require.NotNil(t, holder.ContestedUntil, "the job closed a contest opened after it asked")
	assert.True(t, holder.ContestedUntil.Equal(second))
	assert.Equal(t, routing.StatusVerified, holder.Status)
	_, err = h.forward.ResolveRecipient(ctx, "example.com", "hello")
	require.ErrorIs(t, err, forward.ErrDomainContested, "mail is held for as long as the contest is open")
}

// What the recheck job reports when it is done: the contests still open
// past the end of their window, and when the first of them ended.
func TestRoutingRepository_OverdueContestsAreThoseOpenPastTheirWindow(t *testing.T) {
	if testing.Short() {
		t.Skip("requires docker")
	}
	pool := startPostgresPool(t)
	h := newHeldDomain(t, pool)
	ctx := context.Background()
	hour := func(n int) time.Time { return at.Add(time.Duration(n) * time.Hour) }

	n, oldest, err := h.repo.OverdueContests(ctx, hour(1000))
	require.NoError(t, err)
	assert.Zero(t, n)
	assert.True(t, oldest.IsZero())

	// Two more held domains, contested until hours 30 and 50; the first
	// until hour 72.
	for i, until := range []int{30, 50} {
		d, err := h.repo.CreateDomain(ctx, h.holder.UserID, fmt.Sprintf("other%d.test", i), fmt.Sprintf("tok-%d", i))
		require.NoError(t, err)
		require.NoError(t, h.repo.SetDomainStatus(ctx, d.ID, routing.StatusVerified, &at))
		_, err = h.repo.OpenContest(ctx, d.ID, hour(until), at)
		require.NoError(t, err)
	}
	_, err = h.repo.OpenContest(ctx, h.holder.ID, hour(72), at)
	require.NoError(t, err)

	n, _, err = h.repo.OverdueContests(ctx, hour(29))
	require.NoError(t, err)
	assert.Zero(t, n, "no window has ended yet")

	n, oldest, err = h.repo.OverdueContests(ctx, hour(50))
	require.NoError(t, err)
	assert.Equal(t, 2, n, "a window that ends now has ended")
	assert.True(t, oldest.Equal(hour(30)))

	// A contest that is settled or closed is no longer counted.
	require.NoError(t, h.repo.SupersedeDomain(ctx, h.holder.ID, h.rival.ID, hour(72)))
	n, oldest, err = h.repo.OverdueContests(ctx, hour(100))
	require.NoError(t, err)
	assert.Equal(t, 2, n)
	assert.True(t, oldest.Equal(hour(30)))
}
