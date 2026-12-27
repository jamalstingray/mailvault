package routing

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// --- who a contested domain goes to ----------------------------------------
//
// The window of a contest is the holder's time to answer. It is not a wait
// that each claim has to serve, and the claim that opened the contest has no
// standing for having opened it: when the window has passed with the
// holder's record still gone, the domain goes to the oldest claim whose
// record is published then. These tests put a third account beside the two
// of a contest and run every ending two ways, settled by the recheck job and
// settled by a request to verify, which must agree.

// third adds a third account's claim on the contested name, made after the
// other two.
func (c *contest) third(t *testing.T) (Domain, string) {
	t.Helper()
	d, err := c.uc().AddDomain(context.Background(), "third", "example.com")
	require.NoError(t, err)
	return d, TXTValue(d.VerificationToken)
}

// settledBy is the ways a contest whose window has ended gets settled.
var settledBy = map[string]func(c *contest, asking Domain) error{
	"the recheck job": func(c *contest, _ Domain) error {
		return c.uc().RecheckDomains(context.Background())
	},
	"a request to verify": func(c *contest, asking Domain) error {
		_, err := c.uc().VerifyDomain(context.Background(), asking.UserID, asking.ID)
		return err
	},
}

func (c *contest) statuses(t *testing.T, claims ...Domain) []string {
	t.Helper()
	out := make([]string, len(claims))
	for i, d := range claims {
		out[i] = c.get(t, d).Status
	}
	return out
}

// The account that opened the contest took its record down, and a third
// account's is in the zone when the window ends. The domain goes to the
// third: the holder had the whole window to answer and did not, and DNS
// vouches for the third account now.
func TestContest_AClaimMadeDuringTheWindowTakesTheDomainIfItsRecordIsTheOneThere(t *testing.T) {
	for name, settle := range settledBy {
		t.Run(name, func(t *testing.T) {
			c := newContest(t)
			until := c.open(t)

			// Made an hour before the window ends: it has waited for nothing.
			c.now = until.Add(-time.Hour)
			third, thirdRecord := c.third(t)
			c.publish(thirdRecord)
			c.now = until

			require.NoError(t, settle(c, third))

			assert.Equal(t, []string{StatusSuperseded, StatusPending, StatusVerified}, c.statuses(t, c.holder, c.rival, third))
			assert.Nil(t, c.get(t, third).ContestedUntil)
		})
	}
}

// Both waiting claims have their records in the zone when the window ends.
// The older claim takes the domain whoever asks, and the other is refused
// the way any claim is while the holder's record stands.
func TestContest_OfTwoClaimsWithARecordTheOlderTakesTheDomain(t *testing.T) {
	for name, settle := range settledBy {
		t.Run(name, func(t *testing.T) {
			c := newContest(t)
			until := c.open(t)
			third, thirdRecord := c.third(t)
			c.publish(c.rivalRecord, thirdRecord)
			c.now = until

			err := settle(c, third)

			if name == "a request to verify" {
				require.ErrorIs(t, err, ErrDomainTaken, "the third account asked, and the older claim came first")
				assert.Equal(t, StatusFailed, c.get(t, third).Status)
			} else {
				require.NoError(t, err)
			}
			assert.Equal(t, []string{StatusSuperseded, StatusVerified}, c.statuses(t, c.holder, c.rival))
			assert.NotEqual(t, StatusVerified, c.get(t, third).Status)
		})
	}
}

// The holder's record is back when the window ends. However many claims
// have theirs published beside it, the holder keeps the domain and the
// contest is over.
func TestContest_AHolderWhoseRecordIsBackKeepsTheDomainFromAnyNumberOfClaims(t *testing.T) {
	for name, settle := range settledBy {
		t.Run(name, func(t *testing.T) {
			c := newContest(t)
			until := c.open(t)
			third, thirdRecord := c.third(t)
			c.publish(c.holderRecord, c.rivalRecord, thirdRecord)
			c.now = until

			err := settle(c, third)

			if name == "a request to verify" {
				require.ErrorIs(t, err, ErrDomainTaken)
			} else {
				require.NoError(t, err)
			}
			holder := c.get(t, c.holder)
			assert.Equal(t, StatusVerified, holder.Status)
			assert.Nil(t, holder.ContestedUntil)
			assert.Nil(t, holder.TXTMissingSince)
			assert.NotEqual(t, StatusVerified, c.get(t, c.rival).Status)
			assert.NotEqual(t, StatusVerified, c.get(t, third).Status)
		})
	}
}

// A claim with no record of its own in the zone settles nothing by asking,
// even after the window: it is told its verification failed, and the
// contest waits for the job or for a claim that can show something.
func TestContest_AClaimWithoutARecordSettlesNothingByAsking(t *testing.T) {
	c := newContest(t)
	until := c.open(t)
	third, thirdRecord := c.third(t)
	c.publish(thirdRecord)
	c.now = until

	_, err := c.uc().VerifyDomain(context.Background(), "rival", c.rival.ID)

	require.ErrorIs(t, err, ErrVerificationFailed)
	holder := c.get(t, c.holder)
	assert.Equal(t, StatusVerified, holder.Status)
	require.NotNil(t, holder.ContestedUntil, "the contest is still there to be settled")
	assert.Equal(t, StatusPending, c.get(t, third).Status)
}

// A third account that proves its record while a contest is open joins that
// contest. It does not open one of its own, and the window is not started
// again for it: the holder's time to answer runs from the first claim that
// showed the record was gone.
func TestContest_ASecondClaimJoinsTheContestAndDoesNotRestartIt(t *testing.T) {
	c := newContest(t)
	until := c.open(t)
	third, thirdRecord := c.third(t)
	c.publish(c.rivalRecord, thirdRecord)

	c.now = until.Add(-time.Hour)
	_, err := c.uc().VerifyDomain(context.Background(), "third", third.ID)

	var contested *ContestedError
	require.ErrorAs(t, err, &contested)
	assert.Equal(t, until, contested.Until)
	assert.Equal(t, until, *c.get(t, c.holder).ContestedUntil)
	assert.Equal(t, StatusPending, c.get(t, third).Status)
}

// Contests on different domains whose windows end in the same instant are
// all settled by the one run that finds them, each on its own zone.
func TestContest_ContestsThatEndTogetherAreEachSettled(t *testing.T) {
	c := newContest(t)
	ctx := context.Background()

	other, err := c.uc().AddDomain(ctx, "holder", "other.test")
	require.NoError(t, err)
	otherRival, err := c.uc().AddDomain(ctx, "rival", "other.test")
	require.NoError(t, err)
	zone := func(example, otherTest []string) {
		c.dns.records = map[string][]string{TXTName("example.com"): example, TXTName("other.test"): otherTest}
	}
	zone([]string{c.holderRecord}, []string{TXTValue(other.VerificationToken)})
	_, err = c.uc().VerifyDomain(ctx, "holder", other.ID)
	require.NoError(t, err)

	// Both contests open at t0, so both end at the same time.
	zone([]string{c.rivalRecord}, []string{TXTValue(otherRival.VerificationToken)})
	for _, d := range []Domain{c.rival, otherRival} {
		_, err = c.uc().VerifyDomain(ctx, "rival", d.ID)
		require.ErrorIs(t, err, ErrDomainContested)
	}

	// One changes hands; on the other the rival's record is gone again.
	zone([]string{c.rivalRecord}, nil)
	c.now = t0.Add(window)
	require.NoError(t, c.uc().RecheckDomains(ctx))

	assert.Equal(t, []string{StatusSuperseded, StatusVerified}, c.statuses(t, c.holder, c.rival))
	kept := c.get(t, other)
	assert.Equal(t, StatusVerified, kept.Status)
	assert.Nil(t, kept.ContestedUntil, "nobody could show the second domain was theirs, and its contest closed")
	assert.Equal(t, StatusPending, c.get(t, otherRival).Status)
}
