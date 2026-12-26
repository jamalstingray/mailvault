package api

import (
	"crypto/ed25519"
	"encoding/base64"
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// --- well-known signing keys --------------------------------------------------

// TestWellKnownSigningKeys_IsPublicAndCarriesNoPrivateMaterial proves the
// route answers with no API key at all, and that what it publishes decodes
// to exactly an Ed25519 public key's length — 32 bytes. Anything longer
// would be a private key that escaped, which is the failure this test
// exists to catch.
func TestWellKnownSigningKeys_IsPublicAndCarriesNoPrivateMaterial(t *testing.T) {
	pub, _, err := ed25519.GenerateKey(nil)
	require.NoError(t, err)

	ts := newTestServer(t, Config{SigningKeys: []SigningKey{
		{ID: "2026-09", Alg: "ed25519", PublicKey: base64.StdEncoding.EncodeToString(pub)},
	}})

	// No API key: receivers must be able to fetch this without an account.
	status, body := ts.do(t, http.MethodGet, "/.well-known/mailvault-webhook-keys", "", nil)
	require.Equal(t, http.StatusOK, status)

	keysRaw, ok := body["keys"].([]any)
	require.True(t, ok, "keys missing or wrong shape: %v", body)
	require.NotEmpty(t, keysRaw)
	key, ok := keysRaw[0].(map[string]any)
	require.True(t, ok, "key entry wrong shape: %v", keysRaw[0])
	assert.Equal(t, "ed25519", key["alg"])

	pk, _ := key["public_key"].(string)
	require.NotEmpty(t, pk)
	raw, err := base64.StdEncoding.DecodeString(pk)
	require.NoError(t, err)
	assert.Len(t, raw, 32)
}

// TestWellKnownSigningKeys_NoKeysConfiguredRendersAnEmptyList proves an
// unconfigured deployment answers with an empty list rather than a 404 —
// see router.go for why the route is mounted unconditionally.
func TestWellKnownSigningKeys_NoKeysConfiguredRendersAnEmptyList(t *testing.T) {
	ts := newTestServer(t, Config{})

	status, body := ts.do(t, http.MethodGet, "/.well-known/mailvault-webhook-keys", "", nil)
	require.Equal(t, http.StatusOK, status)
	assert.Equal(t, []any{}, body["keys"])
}
