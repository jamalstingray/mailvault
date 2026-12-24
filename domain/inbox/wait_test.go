package inbox

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type waitResult struct {
	msgs   []Message
	cursor int64
	err    error
	took   time.Duration
}

// startWait runs Messages in the background and delivers its result.
func startWait(ctx context.Context, uc *UseCase, userID, inboxID string, q Query, wait time.Duration) <-chan waitResult {
	out := make(chan waitResult, 1)
	go func() {
		start := time.Now()
		msgs, cursor, err := uc.Messages(ctx, userID, inboxID, q, wait)
		out <- waitResult{msgs, cursor, err, time.Since(start)}
	}()
	return out
}

func result(t *testing.T, ch <-chan waitResult) waitResult {
	t.Helper()
	select {
	case r := <-ch:
		return r
	case <-time.After(5 * time.Second):
		t.Fatal("the wait did not return")
		return waitResult{}
	}
}

func heldWaits(uc *UseCase, userID string) int {
	uc.mu.Lock()
	defer uc.mu.Unlock()
	return uc.waits[userID]
}

// requireHeld blocks until userID holds exactly n waits.
func requireHeld(t *testing.T, uc *UseCase, userID string, n int) {
	t.Helper()
	require.Eventually(t, func() bool { return heldWaits(uc, userID) == n }, 5*time.Second, time.Millisecond)
}

func TestWait_ReturnsSoonAfterAMatchingDeposit(t *testing.T) {
	uc := newTestUseCase(newFakeRepo(), testConfig())
	id := addInbox(t, uc, testUser)

	ch := startWait(context.Background(), uc, testUser, id, Query{To: "user@example.com"}, 5*time.Second)
	time.Sleep(50 * time.Millisecond)
	_, err := uc.Deposit(context.Background(), deposit(id, "user@example.com", 1))
	require.NoError(t, err)

	r := result(t, ch)
	require.NoError(t, r.err)
	require.Len(t, r.msgs, 1)
	assert.Equal(t, "user@example.com", r.msgs[0].Recipient)
	assert.EqualValues(t, 1, r.cursor)
	assert.Less(t, r.took, 500*time.Millisecond)
}

func TestWait_ReturnsEmptyWhenItElapses(t *testing.T) {
	uc := newTestUseCase(newFakeRepo(), testConfig())
	id := addInbox(t, uc, testUser)

	r := result(t, startWait(context.Background(), uc, testUser, id, Query{Since: 5}, 60*time.Millisecond))
	require.NoError(t, r.err)
	assert.Equal(t, []Message{}, r.msgs)
	assert.EqualValues(t, 5, r.cursor)
	assert.GreaterOrEqual(t, r.took, 60*time.Millisecond)
}

// depositAfterList stores d right after the first listing, which is mail that
// arrives once a wait has begun.
type depositAfterList struct {
	*fakeRepo
	d    Deposit
	once sync.Once
}

func (r *depositAfterList) ListMessages(ctx context.Context, userID, inboxID string, q Query) ([]Message, error) {
	msgs, err := r.fakeRepo.ListMessages(ctx, userID, inboxID, q)
	r.once.Do(func() { _, _ = r.Deposit(ctx, r.d, Limits{}) })
	return msgs, err
}

func TestWait_LooksOnceMoreWhenItElapses(t *testing.T) {
	cfg := testConfig()
	cfg.PollInterval = time.Hour // so only a look at the end can find the mail
	repo := &depositAfterList{fakeRepo: newFakeRepo()}
	uc := newTestUseCase(repo, cfg)
	id := addInbox(t, uc, testUser)
	repo.d = deposit(id, "user@example.com", 1)

	r := result(t, startWait(context.Background(), uc, testUser, id, Query{}, 20*time.Millisecond))
	require.NoError(t, r.err)
	require.Len(t, r.msgs, 1)
	assert.EqualValues(t, 1, r.cursor)
}

func TestWait_IsClampedToMaxWait(t *testing.T) {
	cfg := testConfig()
	cfg.MaxWait = 50 * time.Millisecond
	uc := newTestUseCase(newFakeRepo(), cfg)
	id := addInbox(t, uc, testUser)

	r := result(t, startWait(context.Background(), uc, testUser, id, Query{}, time.Hour))
	require.NoError(t, r.err)
	assert.Empty(t, r.msgs)
	assert.GreaterOrEqual(t, r.took, 50*time.Millisecond)
	assert.Less(t, r.took, time.Second)
}

func TestWait_IsNotWokenByAnotherRecipient(t *testing.T) {
	uc := newTestUseCase(newFakeRepo(), testConfig())
	id := addInbox(t, uc, testUser)

	ch := startWait(context.Background(), uc, testUser, id, Query{To: "user@example.com"}, 200*time.Millisecond)
	requireHeld(t, uc, testUser, 1)
	_, err := uc.Deposit(context.Background(), deposit(id, "other@example.com", 1))
	require.NoError(t, err)

	r := result(t, ch)
	require.NoError(t, r.err)
	assert.Empty(t, r.msgs)
	assert.Zero(t, r.cursor)
	assert.GreaterOrEqual(t, r.took, 200*time.Millisecond)
}

func TestWait_DoesNotHoldWhenMailIsAlreadyThere(t *testing.T) {
	cfg := testConfig()
	cfg.MaxWaitsPerUser = 0 // taking a slot would fail
	uc := newTestUseCase(newFakeRepo(), cfg)
	id := addInbox(t, uc, testUser)
	_, err := uc.Deposit(context.Background(), deposit(id, "user@example.com", 1))
	require.NoError(t, err)

	r := result(t, startWait(context.Background(), uc, testUser, id, Query{}, 30*time.Second))
	require.NoError(t, r.err)
	assert.Len(t, r.msgs, 1)
	assert.Less(t, r.took, time.Second)
}

func TestWait_BoundsConcurrentWaitsPerUser(t *testing.T) {
	cfg := testConfig()
	cfg.MaxWaitsPerUser = 2
	uc := newTestUseCase(newFakeRepo(), cfg)
	t.Cleanup(uc.Shutdown)
	id, otherID := addInbox(t, uc, testUser), addInbox(t, uc, "user-2")

	startWait(context.Background(), uc, testUser, id, Query{}, 30*time.Second)
	startWait(context.Background(), uc, testUser, id, Query{}, 30*time.Second)
	requireHeld(t, uc, testUser, 2)

	r := result(t, startWait(context.Background(), uc, testUser, id, Query{}, 30*time.Second))
	assert.ErrorIs(t, r.err, ErrTooManyWaits)
	assert.Less(t, r.took, time.Second)
	assert.Equal(t, 2, heldWaits(uc, testUser), "a refused wait must not change the count")

	r = result(t, startWait(context.Background(), uc, "user-2", otherID, Query{}, 30*time.Millisecond))
	assert.NoError(t, r.err)
}

func TestWait_FreesItsSlotWhenItEnds(t *testing.T) {
	cfg := testConfig()
	cfg.MaxWaitsPerUser = 2
	uc := newTestUseCase(newFakeRepo(), cfg)
	t.Cleanup(uc.Shutdown)
	id := addInbox(t, uc, testUser)

	startWait(context.Background(), uc, testUser, id, Query{}, 30*time.Second)
	requireHeld(t, uc, testUser, 1)
	require.NoError(t, result(t, startWait(context.Background(), uc, testUser, id, Query{}, 50*time.Millisecond)).err)

	r := result(t, startWait(context.Background(), uc, testUser, id, Query{}, 30*time.Millisecond))
	assert.NoError(t, r.err)
}

func TestWait_ACancelledContextFreesTheSlot(t *testing.T) {
	cfg := testConfig()
	cfg.MaxWaitsPerUser = 1
	uc := newTestUseCase(newFakeRepo(), cfg)
	id := addInbox(t, uc, testUser)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ch := startWait(ctx, uc, testUser, id, Query{}, 30*time.Second)
	requireHeld(t, uc, testUser, 1)
	cancel()
	r := result(t, ch)
	assert.ErrorIs(t, r.err, context.Canceled)
	assert.Less(t, r.took, 5*time.Second)

	r = result(t, startWait(context.Background(), uc, testUser, id, Query{}, 30*time.Millisecond))
	assert.NoError(t, r.err)
}

func TestWait_ShutdownReleasesEveryHeldWait(t *testing.T) {
	uc := newTestUseCase(newFakeRepo(), testConfig())
	id := addInbox(t, uc, testUser)

	var held []<-chan waitResult
	for range 3 {
		held = append(held, startWait(context.Background(), uc, testUser, id, Query{Since: 4}, 30*time.Second))
	}
	requireHeld(t, uc, testUser, 3)

	start := time.Now()
	uc.Shutdown()
	uc.Shutdown() // idempotent
	for _, ch := range held {
		r := result(t, ch)
		require.NoError(t, r.err)
		assert.Equal(t, []Message{}, r.msgs)
		assert.EqualValues(t, 4, r.cursor)
	}
	assert.Less(t, time.Since(start), 500*time.Millisecond)

	r := result(t, startWait(context.Background(), uc, testUser, id, Query{Since: 4}, 30*time.Second))
	require.NoError(t, r.err)
	assert.Empty(t, r.msgs)
	assert.Less(t, r.took, 500*time.Millisecond)
}

func TestWait_AnInboxDeletedWhileWaitingIsNotFound(t *testing.T) {
	uc := newTestUseCase(newFakeRepo(), testConfig())
	id := addInbox(t, uc, testUser)

	ch := startWait(context.Background(), uc, testUser, id, Query{}, 30*time.Second)
	requireHeld(t, uc, testUser, 1)
	require.NoError(t, uc.Delete(context.Background(), testUser, id))

	r := result(t, ch)
	assert.ErrorIs(t, r.err, ErrNotFound)
	assert.Zero(t, heldWaits(uc, testUser))
}
