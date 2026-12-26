package api

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mailvault/mailvault/domain/account"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// usedAccounts authenticates any key "mv_<id>" as key <id> and records what
// is done about its last-used time. Everything else an Accounts does is
// absent: these tests never get that far.
type usedAccounts struct {
	Accounts

	// lastUsed is what the stored key says, as Authenticate reports it.
	lastUsed func(keyID string) *time.Time
	// touch is what a write does; nil succeeds at once.
	touch func(ctx context.Context, keyID string) error

	writes   atomic.Int64
	inFlight atomic.Int64
	peak     atomic.Int64
}

func (u *usedAccounts) Authenticate(_ context.Context, key string) (account.User, account.APIKey, error) {
	id := key[len(account.KeyPrefix):]
	k := account.APIKey{ID: id, UserID: "user-1", Name: "default", CreatedAt: testTime}
	if u.lastUsed != nil {
		k.LastUsedAt = u.lastUsed(id)
	}
	return account.User{ID: "user-1", Email: "a@b.test", CreatedAt: testTime}, k, nil
}

func (u *usedAccounts) TouchKey(ctx context.Context, keyID string) error {
	now := u.inFlight.Add(1)
	defer u.inFlight.Add(-1)
	for {
		peak := u.peak.Load()
		if now <= peak || u.peak.CompareAndSwap(peak, now) {
			break
		}
	}
	u.writes.Add(1)
	if u.touch != nil {
		return u.touch(ctx, keyID)
	}
	return nil
}

func usedServer(t *testing.T, accounts *usedAccounts) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(NewRouter(Config{}, Services{Accounts: accounts, Routing: newFakeRouting()}, testLogger()))
	t.Cleanup(srv.Close)
	return srv
}

// whoAmI authenticates as key id and returns the status and how long the
// request took.
func whoAmI(t *testing.T, srv *httptest.Server, id string) (int, time.Duration) {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, srv.URL+"/v1/me", nil)
	require.NoError(t, err)
	req.Header.Set("Authorization", "Bearer "+account.KeyPrefix+id)
	start := time.Now()
	resp, err := srv.Client().Do(req)
	require.NoError(t, err)
	_ = resp.Body.Close()
	return resp.StatusCode, time.Since(start)
}

// settled waits for the writes under way to finish and returns how many
// there have been. It waits a little longer than it has to, so a write that
// was about to start is counted too.
func (u *usedAccounts) settled(t *testing.T) int64 {
	t.Helper()
	time.Sleep(50 * time.Millisecond)
	require.Eventually(t, func() bool { return u.inFlight.Load() == 0 }, 5*time.Second, 5*time.Millisecond)
	return u.writes.Load()
}

// A key in constant use is one fact, "it was used just now", not one write
// per request. The stored time here never moves, as it would not for the
// requests that authenticated before the first write landed.
func TestAuth_AKeyInConstantUseIsRecordedOnceNotOncePerRequest(t *testing.T) {
	accounts := &usedAccounts{}
	srv := usedServer(t, accounts)

	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			for range 25 {
				status, _ := whoAmI(t, srv, "key-1")
				assert.Equal(t, http.StatusOK, status)
			}
		})
	}
	wg.Wait()

	assert.Equal(t, int64(1), accounts.settled(t), "200 requests, one last-used write")

	// Another key is another fact.
	whoAmI(t, srv, "key-2")
	assert.Equal(t, int64(2), accounts.settled(t))
}

// What the key itself says decides: recorded within the last minute, it is
// already as accurate as last-used is kept; older than that, it is due.
func TestAuth_LastUsedIsKeptToTheMinute(t *testing.T) {
	ago := func(d time.Duration) *time.Time { at := time.Now().Add(-d); return &at }

	for _, tc := range []struct {
		name       string
		lastUsed   *time.Time
		wantWrites int64
	}{
		{"never used", nil, 1},
		{"used ten seconds ago", ago(10 * time.Second), 0},
		{"used fifty seconds ago", ago(50 * time.Second), 0},
		{"used two minutes ago", ago(2 * time.Minute), 1},
		{"used yesterday", ago(24 * time.Hour), 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			accounts := &usedAccounts{lastUsed: func(string) *time.Time { return tc.lastUsed }}
			srv := usedServer(t, accounts)

			status, _ := whoAmI(t, srv, "key-1")

			require.Equal(t, http.StatusOK, status)
			assert.Equal(t, tc.wantWrites, accounts.settled(t))
		})
	}
}

// A write that failed recorded nothing, so the next request tries again: a
// failure must not leave the key looking unused for a minute.
func TestAuth_ALastUsedWriteThatFailedIsTriedAgainByTheNextRequest(t *testing.T) {
	var failing atomic.Bool
	failing.Store(true)
	accounts := &usedAccounts{touch: func(context.Context, string) error {
		if failing.Load() {
			return errors.New("database is restarting")
		}
		return nil
	}}
	srv := usedServer(t, accounts)

	status, _ := whoAmI(t, srv, "key-1")
	require.Equal(t, http.StatusOK, status, "the request itself is unaffected")
	require.Equal(t, int64(1), accounts.settled(t))

	failing.Store(false)
	whoAmI(t, srv, "key-1")
	assert.Equal(t, int64(2), accounts.settled(t), "tried again")

	whoAmI(t, srv, "key-1")
	assert.Equal(t, int64(2), accounts.settled(t), "and, once it succeeded, not a third time")
}

// A write that cannot complete, because the row is locked or the database is
// slow, is the ordinary way this goes wrong. It must cost what one stuck
// write costs: not a goroutine and a database connection per request, and
// never the request itself.
func TestAuth_AStuckLastUsedWriteNeitherSlowsNorFailsRequests(t *testing.T) {
	release := make(chan struct{})
	accounts := &usedAccounts{touch: func(ctx context.Context, _ string) error {
		select {
		case <-release:
			return nil
		case <-ctx.Done():
			return ctx.Err()
		}
	}}
	srv := usedServer(t, accounts)
	defer close(release)

	var slowest atomic.Int64
	request := func(id string) {
		status, took := whoAmI(t, srv, id)
		assert.Equal(t, http.StatusOK, status)
		for {
			prev := slowest.Load()
			if int64(took) <= prev || slowest.CompareAndSwap(prev, int64(took)) {
				return
			}
		}
	}

	// One key, used a hundred times while its write is stuck.
	var wg sync.WaitGroup
	for range 10 {
		wg.Go(func() {
			for range 10 {
				request("key-1")
			}
		})
	}
	wg.Wait()
	assert.Equal(t, int64(1), accounts.peak.Load(), "one write under way for the key, however often it is used")
	assert.Equal(t, int64(1), accounts.writes.Load())

	// Twenty more keys, each due a write, while every write is stuck.
	for i := range 20 {
		wg.Go(func() { request(fmt.Sprintf("other-%d", i)) })
	}
	wg.Wait()
	assert.LessOrEqual(t, accounts.peak.Load(), int64(4),
		"a handful of writes under way at most, not one per key: each holds a database connection")

	assert.Less(t, time.Duration(slowest.Load()), time.Second, "no request waited on a write")
}
