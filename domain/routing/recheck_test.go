package routing

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"strings"
	"sync"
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

// The values at a domain's verification name are whatever the zone's owner
// put there. Only those with the exact shape of a token this server issues
// are worth asking the repository about; the rest could not be anyone's, and
// some of them (bytes that are not text) the database would refuse outright.
func TestRecheckDomains_OnlyValuesShapedLikeATokenAreLookedUp(t *testing.T) {
	c := newContest(t)
	until := c.open(t)
	token := c.rival.VerificationToken
	c.publish(
		"mailvault-verify=\xff\xfe",
		"mailvault-verify=a\x00b",
		"mailvault-verify=",
		"mailvault-verify=short",
		"mailvault-verify="+strings.ToUpper(token),
		"mailvault-verify="+strings.Repeat("z", len(token)),
		"mailvault-verify="+token+"0",
		"v=spf1 -all",
		"  "+c.rivalRecord+" ", // DNS panels add spaces
	)

	c.now = until
	require.NoError(t, c.uc().RecheckDomains(context.Background()))

	require.Len(t, c.m.askedTokens, 1)
	assert.Equal(t, []string{token}, c.m.askedTokens[0])
	assert.Equal(t, StatusVerified, c.get(t, c.rival).Status)
}

// A run looks at many accounts' domains. One that cannot be dealt with, for
// whatever reason, is left for the next run and reported; the others are
// still looked at.
func TestRecheckDomains_OneDomainThatFailsDoesNotStopTheRun(t *testing.T) {
	c := newContest(t)
	ctx := context.Background()
	other, err := c.uc().AddDomain(ctx, "holder", "other.example")
	require.NoError(t, err)
	c.dns.records[TXTName("other.example")] = []string{TXTValue(other.VerificationToken)}
	_, err = c.uc().VerifyDomain(ctx, "holder", other.ID)
	require.NoError(t, err)
	require.Less(t, c.holder.ID, other.ID, "the one that fails has to come first for this to show anything")

	c.now = t0.Add(25 * time.Hour)
	delete(c.dns.records, TXTName("other.example"))
	c.m.failRecord = map[string]error{c.holder.ID: errors.New("connection reset")}

	err = c.uc().RecheckDomains(ctx)

	require.ErrorContains(t, err, "connection reset")
	require.ErrorContains(t, err, "1 of 2")
	assert.NotNil(t, c.get(t, other).TXTMissingSince, "the second domain was still looked at")
}

// When the run is being shut down there is no point going through the rest.
func TestRecheckDomains_StopsWhenItsContextEnds(t *testing.T) {
	c := newContest(t)
	c.now = t0.Add(25 * time.Hour)
	c.dns.lookups = 0
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	_ = c.uc().RecheckDomains(ctx)

	assert.Zero(t, c.dns.lookups)
}

// --- answers that arrive late ----------------------------------------------
//
// The job reads the claims that are due and only then asks DNS about each,
// and an answer can be ten seconds coming. Whatever a request did to the
// claim in that time was decided on a later answer, and must stand.

// reopenLater has the holder end its contest and the rival open another,
// each a minute after the last: what two requests can do while the job
// waits for DNS. It returns when the new contest ends.
func (c *contest) reopenLater(t *testing.T) time.Time {
	t.Helper()
	c.now = c.now.Add(time.Minute)
	c.publish(c.holderRecord)
	_, err := c.uc().VerifyDomain(context.Background(), "holder", c.holder.ID)
	require.NoError(t, err)
	require.Nil(t, c.get(t, c.holder).ContestedUntil, "the holder's record ended the first contest")

	c.now = c.now.Add(time.Minute)
	return c.open(t)
}

func TestRecheckDomains_ALateAnswerDoesNotCloseAContestOpenedAfterItWasAsked(t *testing.T) {
	for _, call := range []string{
		"RecordTXTCheck", // the first write the job makes with its answer
		"CloseContest",   // the last one
	} {
		t.Run("overtaken before "+call, func(t *testing.T) {
			c := newContest(t)
			first := c.open(t)

			// The window has run out and the zone holds nobody's record:
			// on that answer the job closes the contest.
			c.now = first
			c.publish()
			var second time.Time
			c.m.meanwhile = map[string]func(){call: func() { second = c.reopenLater(t) }}

			require.NoError(t, c.uc().RecheckDomains(context.Background()))

			holder := c.get(t, c.holder)
			require.NotNil(t, holder.ContestedUntil, "the contest opened after the job asked is not the job's to close")
			assert.Equal(t, second, *holder.ContestedUntil)
			assert.Equal(t, StatusVerified, holder.Status)
			assert.Equal(t, StatusPending, c.get(t, c.rival).Status)
		})
	}
}

// The same answer arriving late the other way round: "the record is there",
// asked before a request found it gone and opened a contest.
func TestRecheckDomains_ALateAnswerDoesNotEndAContestOpenedAfterItWasAsked(t *testing.T) {
	c := newContest(t)
	c.now = t0.Add(25 * time.Hour)
	var until time.Time
	c.m.meanwhile = map[string]func(){"RecordTXTCheck": func() {
		c.now = c.now.Add(time.Minute)
		until = c.open(t)
	}}

	require.NoError(t, c.uc().RecheckDomains(context.Background()))

	holder := c.get(t, c.holder)
	require.NotNil(t, holder.ContestedUntil)
	assert.Equal(t, until, *holder.ContestedUntil)
	assert.NotNil(t, holder.TXTMissingSince)
}

// --- a contest the job could not settle -------------------------------------

// logged runs RecheckDomains with a logger the test can read, and returns
// what was logged at WARN.
func (c *contest) recheckLogged(t *testing.T) []map[string]any {
	t.Helper()
	var buf bytes.Buffer
	u := New(c.m, c.dns, slog.New(slog.NewJSONHandler(&buf, nil)),
		WithClock(func() time.Time { return c.now }), WithContestWindow(window), WithRecheckInterval(24*time.Hour))
	require.NoError(t, u.RecheckDomains(context.Background()))

	var warnings []map[string]any
	for _, line := range bytes.Split(bytes.TrimSpace(buf.Bytes()), []byte("\n")) {
		if len(line) == 0 {
			continue
		}
		var entry map[string]any
		require.NoError(t, json.Unmarshal(line, &entry))
		if entry["level"] == "WARN" {
			warnings = append(warnings, entry)
		}
	}
	return warnings
}

// Mail for a contested domain is deferred until the contest is settled, and
// the job is what settles it. When a run leaves a contest open past its
// window, because DNS gave no answer, the operator is told how many and for
// how long: it is the one delay of the job that costs somebody their mail.
func TestRecheckDomains_SaysWhenAContestIsLeftOpenPastItsWindow(t *testing.T) {
	c := newContest(t)
	until := c.open(t)
	c.now = until.Add(3 * time.Hour)
	c.dns.err = &net.DNSError{Err: "timeout", IsTimeout: true, IsTemporary: true}

	var overdue []map[string]any
	for _, w := range c.recheckLogged(t) {
		if _, ok := w["contests"]; ok {
			overdue = append(overdue, w)
		}
	}

	require.Len(t, overdue, 1)
	assert.EqualValues(t, 1, overdue[0]["contests"])
	assert.EqualValues(t, 3*time.Hour, overdue[0]["oldest_overdue_for"])
	require.NotNil(t, c.get(t, c.holder).ContestedUntil, "nothing was decided without an answer")
}

// A run that settles what was due says nothing of the kind, and neither
// does one with a contest whose window is still running.
func TestRecheckDomains_SaysNothingWhenNoContestIsOverdue(t *testing.T) {
	c := newContest(t)
	until := c.open(t)

	c.now = until.Add(-time.Hour)
	for _, w := range c.recheckLogged(t) {
		assert.NotContains(t, w, "contests", "the window is still running")
	}

	c.now = until
	c.publish()
	for _, w := range c.recheckLogged(t) {
		assert.NotContains(t, w, "contests", "the contest was closed by this run")
	}
	assert.Nil(t, c.get(t, c.holder).ContestedUntil)
}

// The job's lookups are made one after another. When they are slow enough
// that a run outlasts the time between runs, the job is behind its schedule,
// and says so.
func TestRunRecheck_SaysWhenARunOutlastsTheTimeBetweenRuns(t *testing.T) {
	c := newContest(t)
	c.now = c.now.Add(48 * time.Hour) // the holder is due a look

	var buf syncBuffer
	ctx, cancel := context.WithCancel(context.Background())
	slow := &slowResolver{delay: 20 * time.Millisecond, asked: cancel}
	u := New(c.m, slow, slog.New(slog.NewJSONHandler(&buf, nil)),
		WithClock(func() time.Time { return c.now }), WithContestWindow(window), WithRecheckInterval(24*time.Hour))

	// The run is cancelled once its one lookup has been asked, which ends
	// the loop after the run.
	u.RunRecheck(ctx, time.Millisecond)

	assert.NotContains(t, buf.String(), "took longer", "a run ended by shutdown is not reported")

	// The same run, left to finish.
	buf.Reset()
	c.now = c.now.Add(48 * time.Hour)
	ctx, cancel = context.WithCancel(context.Background())
	defer cancel()
	slow.asked = func() {}
	done := make(chan struct{})
	go func() { defer close(done); u.RunRecheck(ctx, time.Millisecond) }()
	require.Eventually(t, func() bool { return strings.Contains(buf.String(), "took longer than the time between runs") },
		5*time.Second, 5*time.Millisecond)
	cancel()
	<-done
}

// slowResolver answers every question after delay, with no records.
type slowResolver struct {
	delay time.Duration
	asked func()
}

func (r *slowResolver) LookupTXT(ctx context.Context, _ string) ([]string, error) {
	r.asked()
	select {
	case <-time.After(r.delay):
		return nil, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// syncBuffer is a bytes.Buffer a logger may write to while a test reads it.
type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func (b *syncBuffer) Reset() {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.buf.Reset()
}
