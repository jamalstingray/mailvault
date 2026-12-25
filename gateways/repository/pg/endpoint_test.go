package pg_test

import (
	"context"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/mailvault/mailvault/domain/endpoint"
	pg "github.com/mailvault/mailvault/gateways/repository/pg"
	"github.com/mailvault/mailvault/internal/testpg"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func newEndpointFixture(t *testing.T) (*pg.EndpointRepository, *pg.RoutingRepository, string, context.Context) {
	t.Helper()
	pool, _ := testpg.Start(t)
	ctx := context.Background()
	accounts := pg.NewAccountRepository(pool)
	user, err := accounts.CreateUser(ctx, "endpoints@example.test")
	require.NoError(t, err)
	return pg.NewEndpointRepository(pool), pg.NewRoutingRepository(pool), user.ID, ctx
}

func sampleEndpoint(userID string) endpoint.Endpoint {
	return endpoint.Endpoint{
		UserID:       userID,
		Name:         "prod",
		URL:          "https://hooks.example.test/mail",
		AgeRecipient: "age1ql3z7hjy54pw3hyww5ayyfg7zqgvc7w3j2elw8zmrj2kg5sfn9aqmcac8p",
		Encrypt:      true,
		Format:       endpoint.FormatJSON,
		State:        endpoint.StatePending,
		VerifyToken:  "tok-0000000000000000000000000000",
	}
}

func TestEndpointRepository_CreateAndGet(t *testing.T) {
	if testing.Short() {
		t.Skip("requires docker")
	}
	repo, _, userID, ctx := newEndpointFixture(t)

	created, err := repo.Create(ctx, sampleEndpoint(userID))
	require.NoError(t, err)
	assert.NotEmpty(t, created.ID)
	assert.Equal(t, endpoint.StatePending, created.State)

	got, err := repo.Get(ctx, userID, created.ID)
	require.NoError(t, err)
	assert.Equal(t, created.URL, got.URL)
	assert.Equal(t, created.AgeRecipient, got.AgeRecipient)
	assert.True(t, got.Encrypt)

	byName, err := repo.GetByName(ctx, userID, "prod")
	require.NoError(t, err)
	assert.Equal(t, created.ID, byName.ID)
}

func TestEndpointRepository_DuplicateNameIsRejected(t *testing.T) {
	if testing.Short() {
		t.Skip("requires docker")
	}
	repo, _, userID, ctx := newEndpointFixture(t)
	_, err := repo.Create(ctx, sampleEndpoint(userID))
	require.NoError(t, err)

	_, err = repo.Create(ctx, sampleEndpoint(userID))
	assert.ErrorIs(t, err, endpoint.ErrNameTaken)
}

func TestEndpointRepository_AnotherUsersEndpointIsNotFound(t *testing.T) {
	if testing.Short() {
		t.Skip("requires docker")
	}
	repo, _, userID, ctx := newEndpointFixture(t)
	created, err := repo.Create(ctx, sampleEndpoint(userID))
	require.NoError(t, err)

	const otherUser = "00000000-0000-0000-0000-000000000000"
	_, err = repo.Get(ctx, otherUser, created.ID)
	assert.ErrorIs(t, err, endpoint.ErrNotFound)

	assert.ErrorIs(t, repo.Delete(ctx, otherUser, created.ID), endpoint.ErrNotFound)
}

func TestEndpointRepository_EncryptWithoutAKeyIsRefusedByTheSchema(t *testing.T) {
	if testing.Short() {
		t.Skip("requires docker")
	}
	repo, _, userID, ctx := newEndpointFixture(t)
	e := sampleEndpoint(userID)
	e.AgeRecipient = ""
	// encrypt stays true: this is the combination endpoints_key_present
	// exists to make impossible, and it must fail even if a use case bug
	// lets it through.
	_, err := repo.Create(ctx, e)
	assert.Error(t, err)
}

func TestEndpointRepository_RecordOutcomeTracksConsecutiveFailures(t *testing.T) {
	if testing.Short() {
		t.Skip("requires docker")
	}
	repo, _, userID, ctx := newEndpointFixture(t)
	created, err := repo.Create(ctx, sampleEndpoint(userID))
	require.NoError(t, err)

	now := time.Now().UTC()
	require.NoError(t, repo.RecordOutcome(ctx, created.ID, false, "status 500", now))
	require.NoError(t, repo.RecordOutcome(ctx, created.ID, false, "timeout", now))

	got, err := repo.Get(ctx, userID, created.ID)
	require.NoError(t, err)
	assert.Equal(t, 2, got.ConsecutiveFailures)
	assert.Equal(t, "timeout", got.LastError)
	assert.NotNil(t, got.LastFailureAt)

	// A success resets the counter and clears the error, so "unhealthy" is
	// about now rather than about history.
	require.NoError(t, repo.RecordOutcome(ctx, created.ID, true, "", now))
	got, err = repo.Get(ctx, userID, created.ID)
	require.NoError(t, err)
	assert.Equal(t, 0, got.ConsecutiveFailures)
	assert.Equal(t, "", got.LastError)
	assert.NotNil(t, got.LastSuccessAt)
}

// TestEndpointHealth_RecordOutcomeWritesTheUnderlyingRepository pins the
// adapter gateways/poster/http's Recorder is built from: it takes no `at`
// and must still land on the exact same health columns
// EndpointRepository.RecordOutcome writes when called directly, just
// stamped with the adapter's own clock instead of a caller-supplied one.
func TestEndpointHealth_RecordOutcomeWritesTheUnderlyingRepository(t *testing.T) {
	if testing.Short() {
		t.Skip("requires docker")
	}
	repo, _, userID, ctx := newEndpointFixture(t)
	created, err := repo.Create(ctx, sampleEndpoint(userID))
	require.NoError(t, err)

	health := pg.NewEndpointHealth(repo)
	require.NoError(t, health.RecordOutcome(ctx, created.ID, false, "endpoint replied 500"))

	got, err := repo.Get(ctx, userID, created.ID)
	require.NoError(t, err)
	assert.Equal(t, 1, got.ConsecutiveFailures)
	assert.Equal(t, "endpoint replied 500", got.LastError)
	assert.NotNil(t, got.LastFailureAt)

	require.NoError(t, health.RecordOutcome(ctx, created.ID, true, ""))
	got, err = repo.Get(ctx, userID, created.ID)
	require.NoError(t, err)
	assert.Equal(t, 0, got.ConsecutiveFailures)
	assert.Equal(t, "", got.LastError)
	assert.NotNil(t, got.LastSuccessAt)
}

// The MarkVerified tests pin the consent guarantee behind verification: an
// endpoint becomes verified only for the URL that actually echoed its token.
// The handshake is a network round trip during which the row can be edited,
// deleted or verified by someone else, so the approval is conditional on the
// row still holding the pair the handshake proved, in one statement.

func TestEndpointRepository_MarkVerifiedApprovesTheChallengedConfiguration(t *testing.T) {
	if testing.Short() {
		t.Skip("requires docker")
	}
	repo, _, userID, ctx := newEndpointFixture(t)
	created, err := repo.Create(ctx, sampleEndpoint(userID))
	require.NoError(t, err)

	at := time.Date(2026, 12, 25, 10, 0, 0, 0, time.UTC)
	require.NoError(t, repo.MarkVerified(ctx, created.ID,
		"https://hooks.example.test/mail", "tok-0000000000000000000000000000", at))

	got, err := repo.Get(ctx, userID, created.ID)
	require.NoError(t, err)
	assert.Equal(t, endpoint.StateVerified, got.State)
	require.NotNil(t, got.VerifiedAt)
	assert.True(t, got.VerifiedAt.Equal(at))

	// A second handshake against the same configuration, finishing later,
	// proved the same thing: it is not a conflict.
	later := at.Add(time.Minute)
	require.NoError(t, repo.MarkVerified(ctx, created.ID,
		"https://hooks.example.test/mail", "tok-0000000000000000000000000000", later))
	got, err = repo.Get(ctx, userID, created.ID)
	require.NoError(t, err)
	assert.Equal(t, endpoint.StateVerified, got.State)
}

func TestEndpointRepository_MarkVerifiedRefusesAConfigurationThatIsNoLongerStored(t *testing.T) {
	if testing.Short() {
		t.Skip("requires docker")
	}
	const (
		oldURL, oldToken = "https://hooks.example.test/mail", "tok-0000000000000000000000000000"
		newURL, newToken = "https://hooks.example.test/new-mail", "tok-1111111111111111111111111111"
	)
	tests := []struct {
		name string
		// what the edit that raced the handshake left in the row
		storedURL, storedToken string
		// what the handshake proved
		provenURL, provenToken string
	}{
		{"url and token replaced", newURL, newToken, oldURL, oldToken},
		// Moved away and back: the URL matches again, but the proof on hand
		// predates the edits, and each edit asked for a fresh one.
		{"url restored under a new token", oldURL, newToken, oldURL, oldToken},
		// The token alone must not carry an approval over to another URL.
		{"url replaced under the same token", newURL, oldToken, oldURL, oldToken},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			repo, _, userID, ctx := newEndpointFixture(t)
			created, err := repo.Create(ctx, sampleEndpoint(userID))
			require.NoError(t, err)

			edit := sampleEndpoint(userID)
			edit.URL, edit.VerifyToken, edit.State = tc.storedURL, tc.storedToken, endpoint.StatePending
			_, err = repo.Update(ctx, userID, created.ID, edit)
			require.NoError(t, err)

			err = repo.MarkVerified(ctx, created.ID, tc.provenURL, tc.provenToken, time.Now().UTC())
			assert.ErrorIs(t, err, endpoint.ErrVerificationStale)

			got, err := repo.Get(ctx, userID, created.ID)
			require.NoError(t, err)
			assert.Equal(t, endpoint.StatePending, got.State)
			assert.Nil(t, got.VerifiedAt)
			assert.Equal(t, tc.storedURL, got.URL)

			// The stored configuration is still verifiable on its own proof.
			require.NoError(t, repo.MarkVerified(ctx, created.ID, tc.storedURL, tc.storedToken, time.Now().UTC()))
			got, err = repo.Get(ctx, userID, created.ID)
			require.NoError(t, err)
			assert.Equal(t, endpoint.StateVerified, got.State)
		})
	}
}

func TestEndpointRepository_MarkVerifiedOnADeletedEndpointIsNotFound(t *testing.T) {
	if testing.Short() {
		t.Skip("requires docker")
	}
	repo, _, userID, ctx := newEndpointFixture(t)
	created, err := repo.Create(ctx, sampleEndpoint(userID))
	require.NoError(t, err)
	require.NoError(t, repo.Delete(ctx, userID, created.ID))

	// Deleted and created again under the same name, URL and token: a new
	// endpoint, which the old handshake says nothing about.
	recreated, err := repo.Create(ctx, sampleEndpoint(userID))
	require.NoError(t, err)

	err = repo.MarkVerified(ctx, created.ID, created.URL, created.VerifyToken, time.Now().UTC())
	assert.ErrorIs(t, err, endpoint.ErrNotFound)

	got, err := repo.Get(ctx, userID, recreated.ID)
	require.NoError(t, err)
	assert.Equal(t, endpoint.StatePending, got.State)
	assert.Nil(t, got.VerifiedAt)

	// An id Postgres cannot even parse is the same answer, not a 500.
	err = repo.MarkVerified(ctx, "not-a-uuid", created.URL, created.VerifyToken, time.Now().UTC())
	assert.ErrorIs(t, err, endpoint.ErrNotFound)
}

// TestEndpointRepository_MarkVerifiedRacingAnEditNeverApprovesTheNewURL runs
// the two writes for real, on separate connections. Whichever lands first,
// the row must end pending at the new URL: an approval that lands first is
// reset by the edit, and one that lands second must find the pair gone. A
// check made in a separate read before the write would pass every test above
// and fail this one.
func TestEndpointRepository_MarkVerifiedRacingAnEditNeverApprovesTheNewURL(t *testing.T) {
	if testing.Short() {
		t.Skip("requires docker")
	}
	repo, _, userID, ctx := newEndpointFixture(t)

	const rounds = 100
	for i := 0; i < rounds; i++ {
		e := sampleEndpoint(userID)
		e.Name = fmt.Sprintf("race-%d", i)
		created, err := repo.Create(ctx, e)
		require.NoError(t, err)

		edit := e
		edit.URL, edit.VerifyToken, edit.State = "https://hooks.example.test/new-mail", "tok-1111111111111111111111111111", endpoint.StatePending

		var (
			wg                 sync.WaitGroup
			start              = make(chan struct{})
			markErr, updateErr error
		)
		wg.Add(2)
		go func() {
			defer wg.Done()
			<-start
			markErr = repo.MarkVerified(ctx, created.ID, created.URL, created.VerifyToken, time.Now().UTC())
		}()
		go func() {
			defer wg.Done()
			<-start
			_, updateErr = repo.Update(ctx, userID, created.ID, edit)
		}()
		close(start)
		wg.Wait()

		require.NoError(t, updateErr)
		if markErr != nil {
			require.ErrorIs(t, markErr, endpoint.ErrVerificationStale)
		}
		got, err := repo.Get(ctx, userID, created.ID)
		require.NoError(t, err)
		require.Equal(t, "https://hooks.example.test/new-mail", got.URL)
		require.Equal(t, endpoint.StatePending, got.State, "round %d: the new URL never answered a challenge", i)
		require.Nil(t, got.VerifiedAt)
	}
}

// TestEndpointRepository_UpdateResetsVerificationWhenStateIsPending pins the
// security property behind Update's CASE on verified_at: changing an
// endpoint's URL (or otherwise moving it back to pending) must clear its
// proof that it ever answered a verification challenge. Without this, a
// verified endpoint could be repointed at an unverified URL while still
// reporting itself verified, and mail would start flowing to a destination
// that never proved it wanted it.
func TestEndpointRepository_UpdateResetsVerificationWhenStateIsPending(t *testing.T) {
	if testing.Short() {
		t.Skip("requires docker")
	}
	repo, _, userID, ctx := newEndpointFixture(t)
	created, err := repo.Create(ctx, sampleEndpoint(userID))
	require.NoError(t, err)

	at := time.Now().UTC()
	require.NoError(t, repo.MarkVerified(ctx, created.ID, created.URL, created.VerifyToken, at))

	toUpdate := sampleEndpoint(userID)
	toUpdate.URL = "https://hooks.example.test/new-mail"
	toUpdate.State = endpoint.StatePending
	updated, err := repo.Update(ctx, userID, created.ID, toUpdate)
	require.NoError(t, err)
	assert.Equal(t, endpoint.StatePending, updated.State)
	assert.Nil(t, updated.VerifiedAt)
	assert.Equal(t, toUpdate.URL, updated.URL)

	// Re-Get so the assertion pins what was actually persisted, not just
	// what the RETURNING clause happened to compute.
	got, err := repo.Get(ctx, userID, created.ID)
	require.NoError(t, err)
	assert.Equal(t, endpoint.StatePending, got.State)
	assert.Nil(t, got.VerifiedAt)
	assert.Equal(t, toUpdate.URL, got.URL)
}

// TestEndpointRepository_UpdateKeepsVerificationWhenStateStaysVerified is the
// other half of the CASE in Update: a mutation that always NULLs
// verified_at would still pass the "resets on pending" test above. An
// update that keeps the endpoint verified must leave verified_at alone.
func TestEndpointRepository_UpdateKeepsVerificationWhenStateStaysVerified(t *testing.T) {
	if testing.Short() {
		t.Skip("requires docker")
	}
	repo, _, userID, ctx := newEndpointFixture(t)
	created, err := repo.Create(ctx, sampleEndpoint(userID))
	require.NoError(t, err)

	at := time.Now().UTC()
	require.NoError(t, repo.MarkVerified(ctx, created.ID, created.URL, created.VerifyToken, at))
	verified, err := repo.Get(ctx, userID, created.ID)
	require.NoError(t, err)
	require.NotNil(t, verified.VerifiedAt)

	toUpdate := sampleEndpoint(userID)
	toUpdate.State = endpoint.StateVerified
	toUpdate.Format = endpoint.FormatRaw // change something other than URL/state
	updated, err := repo.Update(ctx, userID, created.ID, toUpdate)
	require.NoError(t, err)
	assert.Equal(t, endpoint.StateVerified, updated.State)
	require.NotNil(t, updated.VerifiedAt)
	assert.True(t, updated.VerifiedAt.Equal(*verified.VerifiedAt))

	got, err := repo.Get(ctx, userID, created.ID)
	require.NoError(t, err)
	assert.Equal(t, endpoint.StateVerified, got.State)
	require.NotNil(t, got.VerifiedAt)
	assert.True(t, got.VerifiedAt.Equal(*verified.VerifiedAt))
}

// TestEndpointRepository_DeleteRemovesTheOwnersEndpoint pins the positive
// path of Delete: without it, a Delete that always reported ErrNotFound
// regardless of ownership would still pass the suite, since the only other
// Delete assertion covers the cross-user rejection.
func TestEndpointRepository_DeleteRemovesTheOwnersEndpoint(t *testing.T) {
	if testing.Short() {
		t.Skip("requires docker")
	}
	repo, _, userID, ctx := newEndpointFixture(t)
	created, err := repo.Create(ctx, sampleEndpoint(userID))
	require.NoError(t, err)

	require.NoError(t, repo.Delete(ctx, userID, created.ID))

	_, err = repo.Get(ctx, userID, created.ID)
	assert.ErrorIs(t, err, endpoint.ErrNotFound)
}
