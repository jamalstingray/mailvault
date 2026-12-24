package inbox

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	testUser      = "user-1"
	testRecipient = "age1ql3z7hjy54pw3hyww5ayyfg7zqgvc7w3j2elw8zmrj2kg5sfn9aqmcac8p"
	testPoll      = 10 * time.Millisecond
)

var testNow = time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)

// --- fakes -----------------------------------------------------------------

// fakeRepo keeps inboxes and messages in memory and records the arguments
// the use case is responsible for.
type fakeRepo struct {
	mu       sync.Mutex
	inboxes  map[string]Inbox
	messages map[string][]Message
	keys     map[string]bool

	maxPerUser    int
	deposits      int
	lastDeposit   Deposit
	lastLimits    Limits
	lastQuery     Query
	expireBefore  []time.Time
	expireErr     error
	expireDeleted int64
}

func newFakeRepo() *fakeRepo {
	return &fakeRepo{
		inboxes:  map[string]Inbox{},
		messages: map[string][]Message{},
		keys:     map[string]bool{},
	}
}

func (f *fakeRepo) Create(_ context.Context, userID, name, ageRecipient string, maxPerUser int) (Inbox, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.maxPerUser = maxPerUser
	ib := Inbox{ID: fmt.Sprintf("inbox-%d", len(f.inboxes)+1), UserID: userID, Name: name, AgeRecipient: ageRecipient}
	f.inboxes[ib.ID] = ib
	return ib, nil
}

func (f *fakeRepo) List(_ context.Context, userID string) ([]Inbox, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := []Inbox{}
	for _, ib := range f.inboxes {
		if ib.UserID == userID {
			out = append(out, ib)
		}
	}
	return out, nil
}

// owned must be called with mu held.
func (f *fakeRepo) owned(userID, id string) (Inbox, error) {
	ib, ok := f.inboxes[id]
	if !ok || ib.UserID != userID {
		return Inbox{}, ErrNotFound
	}
	return ib, nil
}

func (f *fakeRepo) Get(_ context.Context, userID, id string) (Inbox, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.owned(userID, id)
}

func (f *fakeRepo) Delete(_ context.Context, userID, id string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if _, err := f.owned(userID, id); err != nil {
		return err
	}
	delete(f.inboxes, id)
	delete(f.messages, id)
	return nil
}

func (f *fakeRepo) Deposit(_ context.Context, d Deposit, lim Limits) (bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.deposits++
	f.lastDeposit, f.lastLimits = d, lim
	ib, ok := f.inboxes[d.InboxID]
	if !ok {
		return false, ErrNotFound
	}
	if f.keys[d.InboxID+d.IdempotencyKey] {
		return false, nil
	}
	f.keys[d.InboxID+d.IdempotencyKey] = true
	ib.LastSeq++
	f.inboxes[ib.ID] = ib
	f.messages[ib.ID] = append(f.messages[ib.ID], Message{
		InboxID: ib.ID, Seq: ib.LastSeq, Recipient: d.Recipient,
		ReceivedAt: d.ReceivedAt, Size: len(d.Ciphertext), Ciphertext: d.Ciphertext,
	})
	return true, nil
}

func (f *fakeRepo) ListMessages(_ context.Context, userID, inboxID string, q Query) ([]Message, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.lastQuery = q
	if _, err := f.owned(userID, inboxID); err != nil {
		return nil, err
	}
	var out []Message
	for _, m := range f.messages[inboxID] {
		if m.Seq > q.Since && (q.To == "" || m.Recipient == q.To) && len(out) < q.Limit {
			m.Ciphertext = nil
			out = append(out, m)
		}
	}
	return out, nil
}

func (f *fakeRepo) GetMessage(_ context.Context, userID, inboxID string, seq int64) (Message, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if _, err := f.owned(userID, inboxID); err != nil {
		return Message{}, err
	}
	for _, m := range f.messages[inboxID] {
		if m.Seq == seq {
			return m, nil
		}
	}
	return Message{}, ErrNotFound
}

func (f *fakeRepo) DeleteMessage(_ context.Context, userID, inboxID string, seq int64) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if _, err := f.owned(userID, inboxID); err != nil {
		return err
	}
	for i, m := range f.messages[inboxID] {
		if m.Seq == seq {
			f.messages[inboxID] = slices.Delete(f.messages[inboxID], i, i+1)
			return nil
		}
	}
	return ErrNotFound
}

func (f *fakeRepo) DeleteExpired(_ context.Context, before time.Time) (int64, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.expireBefore = append(f.expireBefore, before)
	return f.expireDeleted, f.expireErr
}

func (f *fakeRepo) expireCalls() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.expireBefore)
}

// --- helpers ---------------------------------------------------------------

func testConfig() Config {
	return Config{
		MaxMessageBytes: 5 << 20,
		MaxMessages:     1000,
		MaxBytes:        104857600,
		Retention:       168 * time.Hour,
		MaxWait:         30 * time.Second,
		PollInterval:    testPoll,
		MaxWaitsPerUser: 20,
		MaxPerUser:      10,
		ValidateRecipient: func(s string) error {
			if s != testRecipient {
				return errors.New("not a recipient")
			}
			return nil
		},
	}
}

func newTestUseCase(repo Repository, cfg Config) *UseCase {
	uc := New(repo, cfg, slog.New(slog.NewTextHandler(io.Discard, nil)))
	uc.now = func() time.Time { return testNow }
	return uc
}

func addInbox(t *testing.T, uc *UseCase, userID string) string {
	t.Helper()
	ib, err := uc.Add(context.Background(), userID, "main", testRecipient)
	require.NoError(t, err)
	return ib.ID
}

// deposit returns a valid deposit; n makes its idempotency key unique.
func deposit(inboxID, recipient string, n int) Deposit {
	return Deposit{
		InboxID:        inboxID,
		Recipient:      recipient,
		IdempotencyKey: fmt.Sprintf("%064x", n),
		ReceivedAt:     testNow,
		Ciphertext:     []byte(CiphertextMagic + "sealed"),
	}
}

// --- inboxes ---------------------------------------------------------------

func TestAdd_RejectsNamesThatAreNotIdentifiers(t *testing.T) {
	uc := newTestUseCase(newFakeRepo(), testConfig())
	for _, name := range []string{"", strings.Repeat("a", 65), "a/b", "../x", "a b", "a.b", "a\x00b", "a\nb"} {
		_, err := uc.Add(context.Background(), testUser, name, testRecipient)
		assert.ErrorIs(t, err, ErrInvalidName, "%q", name)
	}
	for _, name := range []string{"main", "qa_1-b", strings.Repeat("a", 64)} {
		ib, err := uc.Add(context.Background(), testUser, name, testRecipient)
		require.NoError(t, err, "%q", name)
		assert.Equal(t, name, ib.Name)
		assert.Equal(t, testRecipient, ib.AgeRecipient)
	}
}

func TestAdd_RejectsARecipientTheValidatorRefuses(t *testing.T) {
	repo := newFakeRepo()
	uc := newTestUseCase(repo, testConfig())
	_, err := uc.Add(context.Background(), testUser, "main", "ssh-ed25519 AAAA")
	assert.ErrorIs(t, err, ErrInvalidRecipient)
	assert.Empty(t, repo.inboxes)
}

func TestAdd_WithNoValidatorRejectsEverything(t *testing.T) {
	repo := newFakeRepo()
	uc := newTestUseCase(repo, Config{})
	_, err := uc.Add(context.Background(), testUser, "main", testRecipient)
	assert.ErrorIs(t, err, ErrInvalidRecipient)
	assert.Empty(t, repo.inboxes)
}

func TestAdd_PassesTheConfiguredLimitToTheRepository(t *testing.T) {
	repo := newFakeRepo()
	addInbox(t, newTestUseCase(repo, testConfig()), testUser)
	assert.Equal(t, 10, repo.maxPerUser)
}

// --- deposits --------------------------------------------------------------

func TestDeposit_OversizeIsRefusedBeforeTheRepository(t *testing.T) {
	repo := newFakeRepo()
	cfg := testConfig()
	cfg.MaxMessageBytes = 64
	uc := newTestUseCase(repo, cfg)
	d := deposit(addInbox(t, uc, testUser), "user@example.com", 1)

	d.Ciphertext = []byte(CiphertextMagic + strings.Repeat("x", 65-len(CiphertextMagic)))
	_, err := uc.Deposit(context.Background(), d)
	assert.ErrorIs(t, err, ErrTooLarge)
	assert.Zero(t, repo.deposits)

	d.Ciphertext = d.Ciphertext[:64]
	stored, err := uc.Deposit(context.Background(), d)
	require.NoError(t, err)
	assert.True(t, stored)
}

func TestDeposit_RefusesAnythingThatIsNotAnAgeFile(t *testing.T) {
	repo := newFakeRepo()
	uc := newTestUseCase(repo, testConfig())
	d := deposit(addInbox(t, uc, testUser), "user@example.com", 1)
	for _, body := range [][]byte{[]byte(`{"subject":"x"}`), nil} {
		d.Ciphertext = body
		_, err := uc.Deposit(context.Background(), d)
		assert.ErrorIs(t, err, ErrNotCiphertext, "%q", body)
	}
	assert.Zero(t, repo.deposits)
}

func TestDeposit_ValidatesTheEnvelope(t *testing.T) {
	repo := newFakeRepo()
	uc := newTestUseCase(repo, testConfig())
	id := addInbox(t, uc, testUser)

	for name, mutate := range map[string]func(*Deposit){
		"short key":     func(d *Deposit) { d.IdempotencyKey = "abc" },
		"non-hex key":   func(d *Deposit) { d.IdempotencyKey = strings.Repeat("a", 63) + "G" },
		"uppercase key": func(d *Deposit) { d.IdempotencyKey = strings.Repeat("A", 64) },
		"bad recipient": func(d *Deposit) { d.Recipient = "not an address" },
		"no inbox":      func(d *Deposit) { d.InboxID = "" },
	} {
		d := deposit(id, "user@example.com", 1)
		mutate(&d)
		_, err := uc.Deposit(context.Background(), d)
		assert.ErrorIs(t, err, ErrInvalidDeposit, name)
		// Callers log errors, so an error must not quote the address.
		assert.NotContains(t, err.Error(), "not an address", name)
	}
	assert.Zero(t, repo.deposits)

	d := deposit(id, " User@Example.COM ", 1)
	d.ReceivedAt = time.Time{}
	stored, err := uc.Deposit(context.Background(), d)
	require.NoError(t, err)
	assert.True(t, stored)
	assert.Equal(t, "user@example.com", repo.lastDeposit.Recipient)
	assert.Equal(t, testNow, repo.lastDeposit.ReceivedAt)
}

func TestDeposit_AFutureReceivedAtIsClampedToNow(t *testing.T) {
	repo := newFakeRepo()
	uc := newTestUseCase(repo, testConfig())
	id := addInbox(t, uc, testUser)

	for i, tc := range []struct{ in, want time.Time }{
		{testNow.AddDate(10, 0, 0), testNow},
		{testNow.Add(time.Nanosecond), testNow},
		{testNow, testNow},
		{testNow.Add(-time.Hour), testNow.Add(-time.Hour)},
	} {
		d := deposit(id, "user@example.com", i)
		d.ReceivedAt = tc.in
		_, err := uc.Deposit(context.Background(), d)
		require.NoError(t, err)
		assert.Equal(t, tc.want, repo.lastDeposit.ReceivedAt, "received at %s", tc.in)
	}
}

func TestDeposit_PassesTheConfiguredLimits(t *testing.T) {
	repo := newFakeRepo()
	uc := newTestUseCase(repo, testConfig())
	_, err := uc.Deposit(context.Background(), deposit(addInbox(t, uc, testUser), "user@example.com", 1))
	require.NoError(t, err)
	assert.Equal(t, Limits{MaxMessages: 1000, MaxBytes: 104857600}, repo.lastLimits)
}

// --- reading ---------------------------------------------------------------

func TestMessages_NormalisesTheToFilter(t *testing.T) {
	repo := newFakeRepo()
	uc := newTestUseCase(repo, testConfig())
	id := addInbox(t, uc, testUser)

	_, _, err := uc.Messages(context.Background(), testUser, id, Query{To: " User@Example.COM "}, 0)
	require.NoError(t, err)
	assert.Equal(t, "user@example.com", repo.lastQuery.To)

	_, _, err = uc.Messages(context.Background(), testUser, id, Query{}, 0)
	require.NoError(t, err)
	assert.Empty(t, repo.lastQuery.To)

	_, _, err = uc.Messages(context.Background(), testUser, id, Query{To: "nope"}, 0)
	assert.ErrorIs(t, err, ErrInvalidAddress)
	// Callers log errors, so an error must not quote the filter.
	assert.NotContains(t, err.Error(), "nope")
}

func TestMessages_LimitDefaultsAndCaps(t *testing.T) {
	repo := newFakeRepo()
	uc := newTestUseCase(repo, testConfig())
	id := addInbox(t, uc, testUser)
	for in, want := range map[int]int{0: 20, -1: 20, 7: 7, 100: 100, 500: 100} {
		_, _, err := uc.Messages(context.Background(), testUser, id, Query{Limit: in}, 0)
		require.NoError(t, err)
		assert.Equal(t, want, repo.lastQuery.Limit, "limit %d", in)
	}
}

func TestMessages_CursorIsTheLastSeqOrSince(t *testing.T) {
	repo := newFakeRepo()
	uc := newTestUseCase(repo, testConfig())
	id := addInbox(t, uc, testUser)
	repo.messages[id] = []Message{{Seq: 3}, {Seq: 4}, {Seq: 7}}

	msgs, cursor, err := uc.Messages(context.Background(), testUser, id, Query{Since: 2}, 0)
	require.NoError(t, err)
	assert.Len(t, msgs, 3)
	assert.EqualValues(t, 7, cursor)

	msgs, cursor, err = uc.Messages(context.Background(), testUser, id, Query{Since: 9}, 0)
	require.NoError(t, err)
	assert.Equal(t, []Message{}, msgs)
	assert.EqualValues(t, 9, cursor)
}

// --- expiry ----------------------------------------------------------------

func TestExpire_DeletesWhatIsOlderThanTheRetention(t *testing.T) {
	repo := newFakeRepo()
	repo.expireDeleted = 3
	deleted, err := newTestUseCase(repo, testConfig()).Expire(context.Background())
	require.NoError(t, err)
	assert.EqualValues(t, 3, deleted)
	assert.Equal(t, []time.Time{testNow.Add(-168 * time.Hour)}, repo.expireBefore)
}

func TestRunExpiry_RunsAtStartAndOutlivesAnError(t *testing.T) {
	repo := newFakeRepo()
	repo.expireErr = errors.New("database is down")
	uc := newTestUseCase(repo, testConfig())
	var logs bytes.Buffer
	uc.log = slog.New(slog.NewTextHandler(&logs, nil))

	run := func(every time.Duration, calls int) {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		done := make(chan struct{})
		go func() { defer close(done); uc.RunExpiry(ctx, every) }()
		require.Eventually(t, func() bool { return repo.expireCalls() >= calls }, 5*time.Second, time.Millisecond)
		cancel()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Fatal("RunExpiry did not return when its context ended")
		}
	}
	run(time.Hour, 1) // the first run does not wait for the period
	run(time.Millisecond, 4)
	assert.Contains(t, logs.String(), "database is down")
}

// --- logging ---------------------------------------------------------------

func TestUseCase_NeverLogsARecipient(t *testing.T) {
	const addr = "marker-lp-4471@example.test"
	ctx := context.Background()
	repo := newFakeRepo()
	uc := newTestUseCase(repo, testConfig())
	var logs bytes.Buffer
	uc.log = slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
	id := addInbox(t, uc, testUser)

	// Held, and nothing arrives.
	_, _, err := uc.Messages(ctx, testUser, id, Query{To: addr}, 3*testPoll)
	require.NoError(t, err)

	_, err = uc.Deposit(ctx, deposit(id, addr, 1))
	require.NoError(t, err)

	// Not held.
	msgs, _, err := uc.Messages(ctx, testUser, id, Query{To: addr}, 0)
	require.NoError(t, err)
	require.Len(t, msgs, 1)
	_, err = uc.Message(ctx, testUser, id, msgs[0].Seq)
	require.NoError(t, err)
	require.NoError(t, uc.DropMessage(ctx, testUser, id, msgs[0].Seq))

	// The deposit is logged, so the capture works.
	assert.Contains(t, logs.String(), id)
	assert.NotContains(t, logs.String(), "marker-lp-4471")
}
