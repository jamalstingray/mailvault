package cli

import (
	"encoding/json"
	"sort"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// An account with more endpoints than one response carries is listed whole,
// and by name, as the list has always been shown.
func TestEndpointList_ListsEveryEndpointOfAnAccountTooLargeForOneResponse(t *testing.T) {
	const endpoints = 2500
	h := newHarness(t)
	h.registerAccount(t)
	h.store.SeedEndpoints("a@example.com", endpoints)
	apiURL, queries := h.recordListings(t, "/v1/endpoints")
	// One more, made last and named to sort first.
	code, _, stderr := h.run(t, "--api-url", apiURL, "endpoint", "add", "a-first", "--url", "https://hooks.example/first", "--no-encrypt")
	require.Equal(t, 0, code, stderr)

	code, stdout, stderr := h.run(t, "--api-url", apiURL, "--output", "json", "endpoint", "list")
	require.Equal(t, 0, code, stderr)

	var got []struct {
		ID   string `json:"id"`
		Name string `json:"name"`
	}
	require.NoError(t, json.Unmarshal([]byte(stdout), &got))
	require.Len(t, got, endpoints+1, "every endpoint is listed")
	names := make([]string, len(got))
	ids := map[string]bool{}
	for i, e := range got {
		require.False(t, ids[e.ID], "endpoint %s is listed twice", e.ID)
		ids[e.ID] = true
		names[i] = e.Name
	}
	assert.Equal(t, "a-first", names[0])
	assert.True(t, sort.StringsAreSorted(names), "listed by name, not in the order the API pages them")
	assert.Greater(t, len(queries()), 1, "a list this long takes more than one response")
}

// Naming one endpoint asks the server for that endpoint. Every command that
// takes an endpoint by name used to download the whole list to find it.
func TestEndpointShow_FindsOneEndpointWithoutDownloadingTheList(t *testing.T) {
	h := newHarness(t)
	h.registerAccount(t)
	h.store.SeedEndpoints("a@example.com", 2500)
	apiURL, queries := h.recordListings(t, "/v1/endpoints")

	code, stdout, stderr := h.run(t, "--api-url", apiURL, "--output", "json", "endpoint", "show", "s02499")
	require.Equal(t, 0, code, stderr)

	var e struct {
		Name string `json:"name"`
	}
	require.NoError(t, json.Unmarshal([]byte(stdout), &e))
	assert.Equal(t, "s02499", e.Name)
	seen := queries()
	require.Len(t, seen, 1, "one request, for one endpoint")
	assert.Equal(t, "s02499", seen[0].Get("name"))

	code, _, stderr = h.run(t, "--api-url", apiURL, "endpoint", "show", "absent")
	assert.Equal(t, exitNotFound, code, stderr)
	assert.Contains(t, stderr, `no endpoint named "absent"`)
}

// An account with more keys than one response carries is listed whole.
func TestKeysList_ListsEveryKeyOfAnAccountTooLargeForOneResponse(t *testing.T) {
	const keys = 2500
	h := newHarness(t)
	h.registerAccount(t)
	h.store.SeedKeys("a@example.com", keys)
	apiURL, queries := h.recordListings(t, "/v1/keys")

	code, stdout, stderr := h.run(t, "--api-url", apiURL, "--output", "json", "keys", "list")
	require.Equal(t, 0, code, stderr)

	var got []struct {
		ID string `json:"id"`
	}
	require.NoError(t, json.Unmarshal([]byte(stdout), &got))
	require.Len(t, got, keys+1, "every key is listed, with the one registered with")
	ids := map[string]bool{}
	for _, k := range got {
		require.False(t, ids[k.ID], "key %s is listed twice", k.ID)
		ids[k.ID] = true
	}
	assert.Greater(t, len(queries()), 1, "a list this long takes more than one response")
}
