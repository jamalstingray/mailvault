package mailvault

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestAddEndpoint_SendsTheDocumentedBody(t *testing.T) {
	var gotPath, gotMethod string
	var gotBody map[string]any

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath, gotMethod = r.URL.Path, r.Method
		_ = json.NewDecoder(r.Body).Decode(&gotBody)
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"id": "ep-1", "name": "prod", "state": "verified", "format": "json", "encrypt": true,
		})
	}))
	defer srv.Close()

	c, err := New(srv.URL, WithAPIKey("key"), WithHTTPClient(srv.Client()))
	require.NoError(t, err)
	got, err := c.AddEndpoint(context.Background(), AddEndpointInput{
		Name: "prod", URL: "https://hooks.test/m", AgeRecipient: "age1abc", Encrypt: true, Format: "json",
	})
	require.NoError(t, err)

	assert.Equal(t, http.MethodPost, gotMethod)
	assert.Equal(t, "/v1/endpoints", gotPath)
	assert.Equal(t, "prod", gotBody["name"])
	assert.Equal(t, "age1abc", gotBody["age_recipient"])
	assert.Equal(t, true, gotBody["encrypt"])
	assert.Equal(t, "ep-1", got.ID)
	assert.Equal(t, "verified", got.State)
}

func TestVerifyEndpoint_PostsToTheVerifySubresource(t *testing.T) {
	var gotPath string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.EscapedPath()
		_ = json.NewEncoder(w).Encode(map[string]any{"id": "ep-1", "state": "verified"})
	}))
	defer srv.Close()

	c, err := New(srv.URL, WithAPIKey("key"), WithHTTPClient(srv.Client()))
	require.NoError(t, err)
	_, err = c.VerifyEndpoint(context.Background(), "ep/1")
	require.NoError(t, err)

	// The id is path-escaped. Asserting EscapedPath rather than Path is the
	// point: r.URL.Path has already decoded %2F, so a test against it would
	// pass even with no escaping at all.
	assert.Equal(t, "/v1/endpoints/ep%2F1/verify", gotPath)
}

func TestWebhookKeys_ReadsThePublishedKeys(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, "/.well-known/mailvault-webhook-keys", r.URL.Path)
		// The route is unauthenticated and must work without a key: verify
		// no Authorization header was sent.
		assert.Empty(t, r.Header.Get("Authorization"),
			"WebhookKeys must not send an Authorization header; the route is unauthenticated")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"keys": []map[string]string{{"id": "1", "alg": "ed25519", "public_key": "AAAA"}},
		})
	}))
	defer srv.Close()

	// Create client without an API key to verify the method works without credentials.
	c, err := New(srv.URL, WithHTTPClient(srv.Client()))
	require.NoError(t, err)
	keys, err := c.WebhookKeys(context.Background())
	require.NoError(t, err)
	require.Len(t, keys, 1)
	assert.Equal(t, "ed25519", keys[0].Alg)
}

func TestGetEndpoint_EscapesTheID(t *testing.T) {
	var gotPath string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.EscapedPath()
		_ = json.NewEncoder(w).Encode(map[string]any{"id": "ep-1", "state": "verified"})
	}))
	defer srv.Close()

	c, err := New(srv.URL, WithAPIKey("key"), WithHTTPClient(srv.Client()))
	require.NoError(t, err)
	_, err = c.GetEndpoint(context.Background(), "ep/1")
	require.NoError(t, err)

	// The id is path-escaped. Asserting EscapedPath rather than Path is the
	// point: r.URL.Path has already decoded %2F, so a test against it would
	// pass even with no escaping at all.
	assert.Equal(t, "/v1/endpoints/ep%2F1", gotPath)
}

func TestUpdateEndpoint_EscapesTheID(t *testing.T) {
	var gotPath string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.EscapedPath()
		_ = json.NewEncoder(w).Encode(map[string]any{"id": "ep-1", "state": "verified"})
	}))
	defer srv.Close()

	c, err := New(srv.URL, WithAPIKey("key"), WithHTTPClient(srv.Client()))
	require.NoError(t, err)
	_, err = c.UpdateEndpoint(context.Background(), "ep/1", AddEndpointInput{
		Name: "test", URL: "https://example.com", AgeRecipient: "age1", Encrypt: true, Format: "json",
	})
	require.NoError(t, err)

	// The id is path-escaped. Asserting EscapedPath rather than Path is the
	// point: r.URL.Path has already decoded %2F, so a test against it would
	// pass even with no escaping at all.
	assert.Equal(t, "/v1/endpoints/ep%2F1", gotPath)
}

func TestDeleteEndpoint_MapsNotFound(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNotFound)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": "not_found", "message": "endpoint not found"})
	}))
	defer srv.Close()

	c, err := New(srv.URL, WithAPIKey("key"), WithHTTPClient(srv.Client()))
	require.NoError(t, err)
	err = c.DeleteEndpoint(context.Background(), "ep-1")
	var apiErr *Error
	require.ErrorAs(t, err, &apiErr)
	assert.Equal(t, http.StatusNotFound, apiErr.StatusCode)
}
