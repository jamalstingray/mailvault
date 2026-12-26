package daemon

import (
	"context"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"runtime"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mailvault/mailvault/app/api"
	"github.com/mailvault/mailvault/domain/account"
	"github.com/mailvault/mailvault/domain/routing"
	"github.com/mailvault/mailvault/gateways/repository/pg"
	"github.com/mailvault/mailvault/internal/testpg"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// touchMeter counts what authenticating costs beyond the lookup: how many
// times last-used was written, how many of those writes were under way at
// once, and how many failed.
type touchMeter struct {
	api.Accounts
	writes   atomic.Int64
	failed   atomic.Int64
	inFlight atomic.Int64
	peak     atomic.Int64
}

func (m *touchMeter) TouchKey(ctx context.Context, keyID string) error {
	now := m.inFlight.Add(1)
	defer m.inFlight.Add(-1)
	for {
		peak := m.peak.Load()
		if now <= peak || m.peak.CompareAndSwap(peak, now) {
			break
		}
	}
	m.writes.Add(1)
	err := m.Accounts.TouchKey(ctx, keyID)
	if err != nil {
		m.failed.Add(1)
	}
	return err
}

// load is what a burst of authenticated requests measured.
type load struct {
	requests   int
	notOK      int
	p50, p99   time.Duration
	slowest    time.Duration
	goroutines int // most seen at once, above what was running before
}

// authenticatedLoad sends GET /v1/me with apiKey from clients goroutines
// until each has sent perClient requests or the deadline passes.
func authenticatedLoad(t *testing.T, ts *httptest.Server, apiKey string, clients, perClient int, deadline time.Duration) load {
	t.Helper()

	client := &http.Client{Transport: &http.Transport{MaxIdleConnsPerHost: clients}, Timeout: 30 * time.Second}
	defer client.CloseIdleConnections()

	before := runtime.NumGoroutine()
	var peak atomic.Int64
	stopSampling := make(chan struct{})
	var sampling sync.WaitGroup
	sampling.Go(func() {
		tick := time.NewTicker(time.Millisecond)
		defer tick.Stop()
		for {
			select {
			case <-stopSampling:
				return
			case <-tick.C:
				if n := int64(runtime.NumGoroutine()); n > peak.Load() {
					peak.Store(n)
				}
			}
		}
	})

	var (
		mu        sync.Mutex
		durations []time.Duration
		notOK     int
	)
	stopAt := time.Now().Add(deadline)
	var wg sync.WaitGroup
	for range clients {
		wg.Go(func() {
			for range perClient {
				if time.Now().After(stopAt) {
					return
				}
				req, err := http.NewRequest(http.MethodGet, ts.URL+"/v1/me", nil)
				if err != nil {
					return
				}
				req.Header.Set("Authorization", "Bearer "+apiKey)
				start := time.Now()
				resp, err := client.Do(req)
				took := time.Since(start)
				ok := err == nil && resp.StatusCode == http.StatusOK
				if err == nil {
					_, _ = io.Copy(io.Discard, resp.Body)
					_ = resp.Body.Close()
				}
				mu.Lock()
				durations = append(durations, took)
				if !ok {
					notOK++
				}
				mu.Unlock()
			}
		})
	}
	wg.Wait()
	close(stopSampling)
	sampling.Wait()

	require.NotEmpty(t, durations)
	slices.Sort(durations)
	return load{
		requests:   len(durations),
		notOK:      notOK,
		p50:        durations[len(durations)/2],
		p99:        durations[len(durations)*99/100],
		slowest:    durations[len(durations)-1],
		goroutines: max(0, int(peak.Load())-before-clients),
	}
}

// What recording "this key was just used" costs, under a load one script
// could produce: 32 clients sharing a key. Authenticating must not turn
// every request into a write, and a write that cannot complete must not take
// authentication down with it.
func TestTouchKey_CostUnderLoad(t *testing.T) {
	if testing.Short() {
		t.Skip("requires docker")
	}

	const clients = 32

	pool, _ := testpg.Start(t)
	ctx := context.Background()
	log := slog.New(slog.NewTextHandler(io.Discard, nil))

	// A server of its own for each measurement, as two processes would be:
	// what one remembers about a key it has written does not carry over.
	start := func(t *testing.T) (*httptest.Server, *touchMeter) {
		meter := &touchMeter{Accounts: account.New(pg.NewAccountRepository(pool), log)}
		routes := routing.New(pg.NewRoutingRepository(pool), &net.Resolver{}, log)
		ts := httptest.NewServer(newRouter(Config{}, api.Services{Accounts: meter, Routing: routes}, nil, log))
		t.Cleanup(ts.Close)
		return ts, meter
	}
	settle := func(meter *touchMeter) {
		// A write that is about to start has not been counted yet.
		time.Sleep(50 * time.Millisecond)
		require.Eventually(t, func() bool { return meter.inFlight.Load() == 0 }, 10*time.Second, 10*time.Millisecond)
	}

	first, _ := start(t)
	var reg map[string]any
	apiDo(t, first, http.MethodPost, "/v1/register", "", map[string]any{"email": "owner@example.com"}, http.StatusCreated, &reg)
	apiKey, ok := reg["api_key"].(string)
	require.True(t, ok)
	var keyID string
	require.NoError(t, pool.QueryRow(ctx, `SELECT id::text FROM api_keys`).Scan(&keyID))

	t.Run("a healthy database", func(t *testing.T) {
		ts, meter := start(t)

		got := authenticatedLoad(t, ts, apiKey, clients, 100, time.Minute)
		settle(meter)

		writes := meter.writes.Load()
		t.Logf("%d requests, %d not 200; p50 %v, p99 %v, slowest %v; %d last-used writes (%.3f per request), %d at once at most, %d failed; %d goroutines above the clients' own at most",
			got.requests, got.notOK, got.p50.Round(10*time.Microsecond), got.p99.Round(10*time.Microsecond), got.slowest.Round(10*time.Microsecond),
			writes, float64(writes)/float64(got.requests), meter.peak.Load(), meter.failed.Load(), got.goroutines)

		assert.Zero(t, got.notOK)
		assert.Equal(t, clients*100, got.requests)
		assert.LessOrEqual(t, writes, int64(2),
			"a burst inside one minute is one use of the key, not %d writes", writes)
		assert.LessOrEqual(t, meter.peak.Load(), int64(1), "one write for a key at a time")

		var lastUsed *time.Time
		require.NoError(t, pool.QueryRow(ctx, `SELECT last_used_at FROM api_keys WHERE id = $1`, keyID).Scan(&lastUsed))
		require.NotNil(t, lastUsed, "the key was used, and says so")
		assert.WithinDuration(t, time.Now(), *lastUsed, time.Minute)
	})

	// Something else holds the key's row: a long transaction, a lock queue.
	// Every last-used write now waits until it times out, holding a database
	// connection while it does.
	t.Run("the key's row is locked", func(t *testing.T) {
		ts, meter := start(t)
		// As if the key had last been used long ago, so that this burst is
		// due a write.
		_, err := pool.Exec(ctx, `UPDATE api_keys SET last_used_at = now() - interval '1 day' WHERE id = $1`, keyID)
		require.NoError(t, err)

		conn, err := pool.Acquire(ctx)
		require.NoError(t, err)
		tx, err := conn.Begin(ctx)
		require.NoError(t, err)
		_, err = tx.Exec(ctx, `SELECT 1 FROM api_keys WHERE id = $1 FOR UPDATE`, keyID)
		require.NoError(t, err)
		unlock := sync.OnceFunc(func() {
			_ = tx.Rollback(ctx)
			conn.Release()
		})
		defer unlock()

		got := authenticatedLoad(t, ts, apiKey, clients, 100, 5*time.Second)
		stuck := meter.inFlight.Load()
		unlock()
		settle(meter)

		writes := meter.writes.Load()
		t.Logf("%d requests, %d not 200; p50 %v, p99 %v, slowest %v; %d last-used writes attempted, %d at once at most, %d failed; %d goroutines above the clients' own at most",
			got.requests, got.notOK, got.p50.Round(10*time.Microsecond), got.p99.Round(10*time.Microsecond), got.slowest.Round(10*time.Microsecond),
			writes, meter.peak.Load(), meter.failed.Load(), got.goroutines)

		assert.Zero(t, got.notOK, "a key still authenticates while its last-used time cannot be written")
		assert.Equal(t, clients*100, got.requests, "and the load finishes, instead of queueing behind the lock")
		assert.Less(t, got.p99, 500*time.Millisecond, "at its usual speed")
		assert.Equal(t, int64(1), stuck, "the write was stuck behind the lock for the whole of the load")
		assert.Equal(t, int64(1), meter.peak.Load(),
			"one stuck write holds one database connection, not one per request")

		// Once the lock is gone the key is recorded as used after all: by
		// the stuck write itself if it got through in time, or by the next
		// request if it timed out.
		after := authenticatedLoad(t, ts, apiKey, 1, 1, time.Minute)
		require.Zero(t, after.notOK)
		settle(meter)

		var lastUsed time.Time
		require.NoError(t, pool.QueryRow(ctx, `SELECT last_used_at FROM api_keys WHERE id = $1`, keyID).Scan(&lastUsed))
		assert.WithinDuration(t, time.Now(), lastUsed, time.Minute, "no longer a day old")
	})
}
