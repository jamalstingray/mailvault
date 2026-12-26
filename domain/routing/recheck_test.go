package routing

import (
	"context"
	"fmt"
	"net"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The server looks at a holder's record on its own from time to time, so
// that a record that has gone missing is known before anyone disputes the
// domain. Looking takes nothing away.
func TestRecheckDomains_RecordsAMissingRecordAndTakesNothingAway(t *testing.T) {
	c := newContest(t)
	c.now = t0.Add(25 * time.Hour)
	c.publish()

	require.NoError(t, c.uc().RecheckDomains(context.Background()))

	holder := c.get(t, c.holder)
	assert.Equal(t, StatusVerified, holder.Status)
	require.NotNil(t, holder.TXTMissingSince)
	assert.Equal(t, c.now, *holder.TXTMissingSince)
	assert.Equal(t, c.now, *holder.TXTCheckedAt)
	assert.Nil(t, holder.ContestedUntil, "nobody claimed the domain, so nothing is contested")

	// The record is back by the next look.
	c.now = c.now.Add(25 * time.Hour)
	c.publish(c.holderRecord)
	require.NoError(t, c.uc().RecheckDomains(context.Background()))
	assert.Nil(t, c.get(t, c.holder).TXTMissingSince)
}

// One look per interval for each domain, and none at all at a claim that
// does not hold its domain: there is nothing of its to watch.
func TestRecheckDomains_LooksAtAHeldDomainOnceEachInterval(t *testing.T) {
	c := newContest(t)
	c.dns.lookups = 0

	c.now = t0.Add(23 * time.Hour)
	require.NoError(t, c.uc().RecheckDomains(context.Background()))
	assert.Zero(t, c.dns.lookups, "verified an hour short of a day ago")

	c.now = t0.Add(24*time.Hour + time.Minute)
	require.NoError(t, c.uc().RecheckDomains(context.Background()))
	assert.Equal(t, 1, c.dns.lookups, "the holder's, and not the rival's pending claim")

	require.NoError(t, c.uc().RecheckDomains(context.Background()))
	assert.Equal(t, 1, c.dns.lookups, "just looked")
}

// A resolver that fails has said nothing, so nothing is recorded, and the
// domain is looked at again on the next run instead of a day later.
func TestRecheckDomains_ADNSFailureRecordsNothing(t *testing.T) {
	c := newContest(t)
	c.now = t0.Add(25 * time.Hour)
	c.dns.err = &net.DNSError{Err: "timeout", IsTimeout: true, IsTemporary: true}

	require.NoError(t, c.uc().RecheckDomains(context.Background()))
	holder := c.get(t, c.holder)
	assert.Nil(t, holder.TXTMissingSince)
	assert.Equal(t, t0, *holder.TXTCheckedAt)

	c.dns.err = nil
	c.dns.lookups = 0
	require.NoError(t, c.uc().RecheckDomains(context.Background()))
	assert.Equal(t, 1, c.dns.lookups)
}

// A contest is settled when its window ends without the claimant having to
// come back: mail for the domain is held while it is open, and it must not
// stay open for want of a request.
func TestRecheckDomains_SettlesAContestWhenItsWindowEnds(t *testing.T) {
	c := newContest(t)
	until := c.open(t)

	c.now = until.Add(-time.Minute)
	require.NoError(t, c.uc().RecheckDomains(context.Background()))
	require.Equal(t, StatusVerified, c.get(t, c.holder).Status, "not before the window ends")
	require.NotNil(t, c.get(t, c.holder).ContestedUntil)

	c.now = until
	require.NoError(t, c.uc().RecheckDomains(context.Background()))
	assert.Equal(t, StatusSuperseded, c.get(t, c.holder).Status)
	rival := c.get(t, c.rival)
	assert.Equal(t, StatusVerified, rival.Status)
	assert.Nil(t, rival.ContestedUntil)
}

// The claimant took its record down again, or walked away: when the window
// ends nobody can show the domain is theirs, and the holder keeps it. The
// contest closes, so its mail flows again.
func TestRecheckDomains_ClosesAContestNobodyCanWin(t *testing.T) {
	c := newContest(t)
	until := c.open(t)

	c.now = until
	c.publish()
	require.NoError(t, c.uc().RecheckDomains(context.Background()))

	holder := c.get(t, c.holder)
	assert.Equal(t, StatusVerified, holder.Status)
	assert.Nil(t, holder.ContestedUntil)
	assert.NotNil(t, holder.TXTMissingSince, "its record is still missing, and still noted")
	assert.Equal(t, StatusPending, c.get(t, c.rival).Status)
}

func TestRecheckDomains_AHolderWhoseRecordIsBackKeepsTheDomain(t *testing.T) {
	c := newContest(t)
	until := c.open(t)

	c.now = until.Add(-time.Hour)
	c.publish(c.holderRecord, c.rivalRecord)
	c.now = until
	require.NoError(t, c.uc().RecheckDomains(context.Background()))

	holder := c.get(t, c.holder)
	assert.Equal(t, StatusVerified, holder.Status)
	assert.Nil(t, holder.ContestedUntil)
	assert.Nil(t, holder.TXTMissingSince)
}

// Anyone can add a claim on any name, so the number of claims waiting on a
// contested domain is not the holder's rival's to bound. A holder who would
// rather not lose the domain must not be able to keep it by burying the one
// claim whose record is published under claims that prove nothing.
func TestRecheckDomains_ClaimsThatProveNothingCannotHideTheOneThatDoes(t *testing.T) {
	c := newContest(t)
	until := c.open(t)
	for i := range 150 {
		id := fmt.Sprintf("a%03d", i) // sorts, and was created, before the rival's
		c.m.domains[id] = Domain{
			ID: id, UserID: fmt.Sprintf("decoy-%d", i), Name: "example.com",
			Status: StatusPending, VerificationToken: fmt.Sprintf("decoy-token-%d", i),
			CreatedAt: t0.Add(-time.Hour),
		}
	}

	c.now = until
	require.NoError(t, c.uc().RecheckDomains(context.Background()))

	assert.Equal(t, StatusVerified, c.get(t, c.rival).Status)
	assert.Equal(t, StatusSuperseded, c.get(t, c.holder).Status)
}

// A request can settle a contest between the job's look at it and the job's
// write. The job finds nothing left to do, which is not a failure: it goes
// on to the other domains instead of giving the run up.
func TestRecheckDomains_AContestSettledMeanwhileIsNotAnError(t *testing.T) {
	c := newContest(t)
	until := c.open(t)
	c.now = until
	c.m.meanwhile = map[string]func(){"SupersedeDomain": func() {
		require.NoError(t, c.m.SupersedeDomain(context.Background(), c.holder.ID, c.rival.ID, until))
	}}

	require.NoError(t, c.uc().RecheckDomains(context.Background()))

	assert.Equal(t, StatusVerified, c.get(t, c.rival).Status)
}
