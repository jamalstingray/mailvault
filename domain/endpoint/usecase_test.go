package endpoint_test

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/mailvault/mailvault/domain/endpoint"
	"github.com/mailvault/mailvault/internal/agecrypt"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const testRecipient = "age1ql3z7hjy54pw3hyww5ayyfg7zqgvc7w3j2elw8zmrj2kg5sfn9aqmcac8p"

func TestMain(m *testing.M) {
	endpoint.ValidateRecipient = func(s string) error {
		_, err := agecrypt.ParseRecipient(s)
		return err
	}
	os.Exit(m.Run())
}

// --- fakes -----------------------------------------------------------------

type fakeRepo struct {
	mu     sync.Mutex
	items  map[string]endpoint.Endpoint
	nextID int
}

func newFakeRepo() *fakeRepo { return &fakeRepo{items: map[string]endpoint.Endpoint{}} }

func (f *fakeRepo) Create(_ context.Context, e endpoint.Endpoint) (endpoint.Endpoint, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, x := range f.items {
		if x.UserID == e.UserID && x.Name == e.Name {
			return endpoint.Endpoint{}, endpoint.ErrNameTaken
		}
	}
	f.nextID++
	e.ID = fmt.Sprintf("ep-%d", f.nextID)
	e.CreatedAt, e.UpdatedAt = time.Unix(0, 0), time.Unix(0, 0)
	f.items[e.ID] = e
	return e, nil
}

func (f *fakeRepo) List(_ context.Context, userID string) ([]endpoint.Endpoint, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := []endpoint.Endpoint{}
	for _, e := range f.items {
		if e.UserID == userID {
			out = append(out, e)
		}
	}
	return out, nil
}

func (f *fakeRepo) Get(_ context.Context, userID, id string) (endpoint.Endpoint, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	e, ok := f.items[id]
	if !ok || e.UserID != userID {
		return endpoint.Endpoint{}, endpoint.ErrNotFound
	}
	return e, nil
}

func (f *fakeRepo) GetByName(_ context.Context, userID, name string) (endpoint.Endpoint, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, e := range f.items {
		if e.UserID == userID && e.Name == name {
			return e, nil
		}
	}
	return endpoint.Endpoint{}, endpoint.ErrNotFound
}

func (f *fakeRepo) Update(_ context.Context, userID, id string, in endpoint.Endpoint) (endpoint.Endpoint, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	e, ok := f.items[id]
	if !ok || e.UserID != userID {
		return endpoint.Endpoint{}, endpoint.ErrNotFound
	}
	e.URL, e.AgeRecipient, e.Encrypt = in.URL, in.AgeRecipient, in.Encrypt
	e.Format, e.State, e.VerifyToken = in.Format, in.State, in.VerifyToken
	if in.State == endpoint.StatePending {
		e.VerifiedAt = nil
	}
	f.items[id] = e
	return e, nil
}

func (f *fakeRepo) Delete(_ context.Context, userID, id string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	e, ok := f.items[id]
	if !ok || e.UserID != userID {
		return endpoint.ErrNotFound
	}
	delete(f.items, id)
	return nil
}

func (f *fakeRepo) MarkVerified(_ context.Context, id, url, token string, at time.Time) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	e, ok := f.items[id]
	if !ok {
		return endpoint.ErrNotFound
	}
	if e.URL != url || e.VerifyToken != token {
		return endpoint.ErrVerificationStale
	}
	e.State, e.VerifiedAt = endpoint.StateVerified, &at
	f.items[id] = e
	return nil
}

func (f *fakeRepo) RecordOutcome(_ context.Context, id string, ok bool, reason string, at time.Time) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	e, found := f.items[id]
	if !found {
		return endpoint.ErrNotFound
	}
	if ok {
		e.ConsecutiveFailures, e.LastError, e.LastSuccessAt = 0, "", &at
	} else {
		e.ConsecutiveFailures++
		e.LastError, e.LastFailureAt = reason, &at
	}
	f.items[id] = e
	return nil
}

type fakeChallenger struct {
	mu                 sync.Mutex
	err                error
	calls              int
	lastURL, lastToken string

	// refuse fails the handshake for specific URLs only, so one endpoint
	// can answer while another stays silent within the same test.
	refuse map[string]error
	// during runs once, in the middle of the first handshake against its
	// URL: after the challenge was issued and before the use case learns
	// the answer. It is where a test interleaves a concurrent request.
	during map[string]func()
}

func (f *fakeChallenger) Challenge(_ context.Context, url, token, _ string) error {
	f.mu.Lock()
	f.calls++
	f.lastURL, f.lastToken = url, token
	err := f.err
	if e, ok := f.refuse[url]; ok {
		err = e
	}
	hook := f.during[url]
	delete(f.during, url)
	f.mu.Unlock()

	// Outside the lock: the hook calls back into the use case, which may
	// challenge again.
	if hook != nil {
		hook()
	}
	return err
}

type fakeURLChecker struct{ err error }

func (f fakeURLChecker) CheckURL(context.Context, string) error { return f.err }

func newUseCase(t *testing.T) (*endpoint.UseCase, *fakeRepo, *fakeChallenger) {
	t.Helper()
	repo, ch := newFakeRepo(), &fakeChallenger{}
	uc := endpoint.New(repo, ch, fakeURLChecker{}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	return uc, repo, ch
}

func validInput() endpoint.Input {
	return endpoint.Input{
		Name:         "prod",
		URL:          "https://hooks.example.test/mail",
		AgeRecipient: testRecipient,
		Encrypt:      true,
		Format:       endpoint.FormatJSON,
	}
}

// --- tests -----------------------------------------------------------------

func TestAdd_VerifiesImmediatelyWhenTheEndpointAnswers(t *testing.T) {
	uc, _, ch := newUseCase(t)

	got, err := uc.Add(context.Background(), "user-1", validInput())
	require.NoError(t, err)

	assert.Equal(t, endpoint.StateVerified, got.State)
	require.NotNil(t, got.VerifiedAt)
	assert.Equal(t, 1, ch.calls)
	assert.Equal(t, "https://hooks.example.test/mail", ch.lastURL)
	assert.Len(t, ch.lastToken, 64, "token is hex of 32 random bytes")
}

func TestAdd_LeavesTheEndpointPendingWhenTheChallengeFails(t *testing.T) {
	uc, _, ch := newUseCase(t)
	ch.err = errors.New("connection refused")

	// A failed challenge is not a failed Add: the endpoint exists, it simply
	// has not proved itself yet, and `endpoint verify` can retry it. Refusing
	// to create it would make a transient outage look like a typo.
	got, err := uc.Add(context.Background(), "user-1", validInput())
	require.NoError(t, err)
	assert.Equal(t, endpoint.StatePending, got.State)
	assert.Nil(t, got.VerifiedAt)
}

func TestAdd_MintsADistinctTokenEachTime(t *testing.T) {
	uc, _, ch := newUseCase(t)
	_, err := uc.Add(context.Background(), "user-1", validInput())
	require.NoError(t, err)
	first := ch.lastToken

	in := validInput()
	in.Name = "staging"
	_, err = uc.Add(context.Background(), "user-1", in)
	require.NoError(t, err)

	assert.NotEqual(t, first, ch.lastToken)
}

func TestAdd_RejectsBadInput(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(*endpoint.Input)
		want   error
	}{
		{"empty name", func(i *endpoint.Input) { i.Name = "" }, endpoint.ErrInvalidName},
		{"name with a space", func(i *endpoint.Input) { i.Name = "my endpoint" }, endpoint.ErrInvalidName},
		{"name too long", func(i *endpoint.Input) { i.Name = string(make([]byte, 65)) }, endpoint.ErrInvalidName},
		{"bad format", func(i *endpoint.Input) { i.Format = "xml" }, endpoint.ErrInvalidFormat},
		{"bad age recipient", func(i *endpoint.Input) { i.AgeRecipient = "not-a-key" }, endpoint.ErrInvalidRecipient},
		{"encrypt with no key", func(i *endpoint.Input) { i.AgeRecipient = "" }, endpoint.ErrKeyRequired},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			uc, _, _ := newUseCase(t)
			in := validInput()
			tc.mutate(&in)
			_, err := uc.Add(context.Background(), "user-1", in)
			assert.ErrorIs(t, err, tc.want)
		})
	}
}

func TestAdd_RejectsAURLTheEgressGuardRefuses(t *testing.T) {
	repo, ch := newFakeRepo(), &fakeChallenger{}
	uc := endpoint.New(repo, ch, fakeURLChecker{err: errors.New("blocked")},
		slog.New(slog.NewTextHandler(io.Discard, nil)))

	_, err := uc.Add(context.Background(), "user-1", validInput())
	assert.ErrorIs(t, err, endpoint.ErrInvalidURL)

	// Nothing was created and nothing was contacted: a blocked URL must not
	// leave a row behind, or an SSRF target becomes a stored, retryable one.
	items, _ := repo.List(context.Background(), "user-1")
	assert.Empty(t, items)
	assert.Zero(t, ch.calls)
}

func TestAdd_AllowsNoEncryptWithoutAKey(t *testing.T) {
	uc, _, _ := newUseCase(t)
	in := validInput()
	in.Encrypt, in.AgeRecipient = false, ""

	got, err := uc.Add(context.Background(), "user-1", in)
	require.NoError(t, err)
	assert.False(t, got.Encrypt)
	assert.Equal(t, "", got.AgeRecipient)
}

func TestAdd_DropsTheKeyWhenEncryptionIsOff(t *testing.T) {
	// Storing a key we will not use invites someone to read the row and
	// believe the payload is encrypted.
	uc, _, _ := newUseCase(t)
	in := validInput()
	in.Encrypt = false

	got, err := uc.Add(context.Background(), "user-1", in)
	require.NoError(t, err)
	assert.Equal(t, "", got.AgeRecipient)
}

func TestUpdate_ChangingTheURLResetsVerification(t *testing.T) {
	uc, _, ch := newUseCase(t)
	created, err := uc.Add(context.Background(), "user-1", validInput())
	require.NoError(t, err)
	require.Equal(t, endpoint.StateVerified, created.State)

	firstToken := ch.lastToken
	ch.err = errors.New("refused") // so the re-challenge leaves it pending

	in := validInput()
	in.URL = "https://other.example.test/mail"
	got, err := uc.Update(context.Background(), "user-1", created.ID, in)
	require.NoError(t, err)

	assert.Equal(t, endpoint.StatePending, got.State)
	assert.Nil(t, got.VerifiedAt)
	assert.NotEqual(t, firstToken, ch.lastToken, "a new URL gets a new token")
}

func TestUpdate_ChangingOnlyTheKeyKeepsVerification(t *testing.T) {
	uc, _, ch := newUseCase(t)
	created, err := uc.Add(context.Background(), "user-1", validInput())
	require.NoError(t, err)
	callsAfterAdd := ch.calls

	in := validInput()
	in.Format = endpoint.FormatRaw

	got, err := uc.Update(context.Background(), "user-1", created.ID, in)
	require.NoError(t, err)
	assert.Equal(t, endpoint.StateVerified, got.State)
	assert.Equal(t, callsAfterAdd, ch.calls, "no re-challenge for a same-URL change")
}

func TestVerify_RetriesTheHandshake(t *testing.T) {
	uc, _, ch := newUseCase(t)
	ch.err = errors.New("refused")
	created, err := uc.Add(context.Background(), "user-1", validInput())
	require.NoError(t, err)
	require.Equal(t, endpoint.StatePending, created.State)

	ch.err = nil
	got, err := uc.Verify(context.Background(), "user-1", created.ID)
	require.NoError(t, err)
	assert.Equal(t, endpoint.StateVerified, got.State)
}

func TestVerify_ReportsTheFailureRatherThanSwallowingIt(t *testing.T) {
	uc, _, ch := newUseCase(t)
	ch.err = errors.New("refused")
	created, err := uc.Add(context.Background(), "user-1", validInput())
	require.NoError(t, err)

	// Add tolerates a failed challenge; an explicit Verify must not, or the
	// CLI has no way to tell the user what went wrong.
	_, err = uc.Verify(context.Background(), "user-1", created.ID)
	assert.ErrorIs(t, err, endpoint.ErrNotVerified)
}

func TestGetAndDelete_EnforceOwnership(t *testing.T) {
	uc, _, _ := newUseCase(t)
	created, err := uc.Add(context.Background(), "user-1", validInput())
	require.NoError(t, err)

	_, err = uc.Get(context.Background(), "user-2", created.ID)
	assert.ErrorIs(t, err, endpoint.ErrNotFound)
	assert.ErrorIs(t, uc.Delete(context.Background(), "user-2", created.ID), endpoint.ErrNotFound)
}

// --- a handshake proves one URL, not whatever is stored when it returns -----

const (
	urlA = "https://hooks.example.test/mail"
	urlB = "https://other.example.test/mail"
	urlC = "https://third.example.test/mail"
)

func inputFor(url string) endpoint.Input {
	in := validInput()
	in.URL = url
	return in
}

// stored reads the endpoint back from the repository: the assertions below
// are about what was persisted, not about what a use case method returned.
func stored(t *testing.T, repo *fakeRepo, id string) endpoint.Endpoint {
	t.Helper()
	e, err := repo.Get(context.Background(), "user-1", id)
	require.NoError(t, err)
	return e
}

func TestVerify_DoesNotApproveAURLChangedDuringTheHandshake(t *testing.T) {
	uc, repo, ch := newUseCase(t)
	ctx := context.Background()

	// B never answers a challenge. A does, but only once the test lets it.
	ch.refuse = map[string]error{urlA: errors.New("refused"), urlB: errors.New("refused")}
	created, err := uc.Add(ctx, "user-1", inputFor(urlA))
	require.NoError(t, err)
	require.Equal(t, endpoint.StatePending, created.State)
	delete(ch.refuse, urlA)

	// While A's handshake is in flight, the owner repoints the endpoint at
	// B. A then echoes its token: a correct answer, about a URL that is no
	// longer the one stored.
	ch.during = map[string]func(){urlA: func() {
		_, err := uc.Update(ctx, "user-1", created.ID, inputFor(urlB))
		require.NoError(t, err)
	}}
	_, err = uc.Verify(ctx, "user-1", created.ID)
	assert.ErrorIs(t, err, endpoint.ErrVerificationStale)

	got := stored(t, repo, created.ID)
	assert.Equal(t, urlB, got.URL)
	assert.Equal(t, endpoint.StatePending, got.State, "B never completed a handshake")
	assert.Nil(t, got.VerifiedAt)
}

func TestAdd_DoesNotApproveAURLChangedDuringTheHandshake(t *testing.T) {
	uc, repo, ch := newUseCase(t)
	ctx := context.Background()
	ch.refuse = map[string]error{urlB: errors.New("refused")}

	// Add's own handshake against A is still in flight when a second
	// request, which found the new endpoint by name, repoints it at B.
	ch.during = map[string]func(){urlA: func() {
		e, err := uc.GetByName(ctx, "user-1", "prod")
		require.NoError(t, err)
		_, err = uc.Update(ctx, "user-1", e.ID, inputFor(urlB))
		require.NoError(t, err)
	}}
	got, err := uc.Add(ctx, "user-1", inputFor(urlA))

	// Like a refused handshake, a superseded one is not a failed Add: the
	// endpoint exists, and what Add reports about it is that it is pending.
	require.NoError(t, err)
	assert.Equal(t, endpoint.StatePending, got.State)
	assert.Nil(t, got.VerifiedAt)

	persisted := stored(t, repo, got.ID)
	assert.Equal(t, urlB, persisted.URL)
	assert.Equal(t, endpoint.StatePending, persisted.State, "B never completed a handshake")
	assert.Nil(t, persisted.VerifiedAt)
}

func TestUpdate_DoesNotApproveAURLChangedDuringTheHandshake(t *testing.T) {
	uc, repo, ch := newUseCase(t)
	ctx := context.Background()
	created, err := uc.Add(ctx, "user-1", inputFor(urlA))
	require.NoError(t, err)
	require.Equal(t, endpoint.StateVerified, created.State)

	// The move to B is being verified when a second edit moves it to C.
	ch.refuse = map[string]error{urlC: errors.New("refused")}
	ch.during = map[string]func(){urlB: func() {
		_, err := uc.Update(ctx, "user-1", created.ID, inputFor(urlC))
		require.NoError(t, err)
	}}
	got, err := uc.Update(ctx, "user-1", created.ID, inputFor(urlB))

	require.NoError(t, err)
	assert.Equal(t, endpoint.StatePending, got.State)
	assert.Nil(t, got.VerifiedAt)

	persisted := stored(t, repo, created.ID)
	assert.Equal(t, urlC, persisted.URL)
	assert.Equal(t, endpoint.StatePending, persisted.State, "C never completed a handshake")
	assert.Nil(t, persisted.VerifiedAt)
}
