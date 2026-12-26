package pg

import (
	"context"
	"fmt"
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

	claimants, err := h.repo.DomainClaimants(ctx, "example.com", 10)
	require.NoError(t, err)
	require.Len(t, claimants, 1)
	assert.Equal(t, h.rival.ID, claimants[0].ID)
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
	require.NoError(t, h.repo.CloseContest(ctx, h.holder.ID))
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
