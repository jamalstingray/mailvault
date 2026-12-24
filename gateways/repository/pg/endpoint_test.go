package pg_test

import (
	"context"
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

func TestEndpointRepository_SetStateVerifies(t *testing.T) {
	if testing.Short() {
		t.Skip("requires docker")
	}
	repo, _, userID, ctx := newEndpointFixture(t)
	created, err := repo.Create(ctx, sampleEndpoint(userID))
	require.NoError(t, err)

	at := time.Now().UTC()
	require.NoError(t, repo.SetState(ctx, created.ID, endpoint.StateVerified, &at))

	got, err := repo.Get(ctx, userID, created.ID)
	require.NoError(t, err)
	assert.Equal(t, endpoint.StateVerified, got.State)
	require.NotNil(t, got.VerifiedAt)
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
	require.NoError(t, repo.SetState(ctx, created.ID, endpoint.StateVerified, &at))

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
	require.NoError(t, repo.SetState(ctx, created.ID, endpoint.StateVerified, &at))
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
