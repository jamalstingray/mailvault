package cli

import (
	"encoding/json"
	"net/http"
	"net/url"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// recordDomainListings fronts the harness's server and keeps the query of
// every listing of domains the command asks for.
func (h *harness) recordDomainListings(t *testing.T) (apiURL string, queries func() []url.Values) {
	t.Helper()
	return h.recordListings(t, "/v1/domains")
}

// recordListings fronts the harness's server and keeps the query of every
// GET of path, which is a listing, that the command asks for.
func (h *harness) recordListings(t *testing.T, path string) (apiURL string, queries func() []url.Values) {
	t.Helper()
	var mu sync.Mutex
	var seen []url.Values
	apiURL = h.proxy(t, func(_ http.ResponseWriter, r *http.Request) bool {
		if r.Method == http.MethodGet && r.URL.Path == path {
			mu.Lock()
			seen = append(seen, r.URL.Query())
			mu.Unlock()
		}
		return false
	})
	return apiURL, func() []url.Values {
		mu.Lock()
		defer mu.Unlock()
		return append([]url.Values(nil), seen...)
	}
}

// An account with more domains than one response may carry is listed whole.
func TestDomainList_ListsEveryDomainOfAnAccountTooLargeForOneResponse(t *testing.T) {
	const domains = 10000
	h := newHarness(t)
	h.registerAccount(t)
	h.store.SeedDomains("a@example.com", domains)
	apiURL, queries := h.recordDomainListings(t)

	code, stdout, stderr := h.run(t, "--api-url", apiURL, "--output", "json", "domain", "list")
	require.Equal(t, 0, code, stderr)

	var got []struct {
		ID string `json:"id"`
	}
	require.NoError(t, json.Unmarshal([]byte(stdout), &got))
	require.Len(t, got, domains, "every domain is listed")
	ids := map[string]bool{}
	for _, d := range got {
		require.False(t, ids[d.ID], "domain %s is listed twice", d.ID)
		ids[d.ID] = true
	}
	assert.Greater(t, len(queries()), 1, "a list this long takes more than one response")
}

// Naming one domain asks the server for that domain. Every command that
// takes a domain by name used to download the whole list to find it, so on
// a large account none of them worked, for any domain.
func TestDomainShow_FindsOneDomainWithoutDownloadingTheList(t *testing.T) {
	h := newHarness(t)
	h.registerAccount(t)
	h.store.SeedDomains("a@example.com", 10000)
	apiURL, queries := h.recordDomainListings(t)

	code, stdout, stderr := h.run(t, "--api-url", apiURL, "--output", "json", "domain", "show", "S09999.Example.")
	require.Equal(t, 0, code, stderr)

	var d struct {
		Domain string `json:"domain"`
	}
	require.NoError(t, json.Unmarshal([]byte(stdout), &d))
	assert.Equal(t, "s09999.example", d.Domain)
	seen := queries()
	require.Len(t, seen, 1, "one request, for one domain")
	assert.Equal(t, "s09999.example", seen[0].Get("name"))

	// A name nobody has claimed, and one no domain could have, are both
	// "no such domain" to the person who typed it.
	for _, name := range []string{"nobody.example", "not a domain"} {
		code, _, stderr = h.run(t, "--api-url", apiURL, "domain", "show", name)
		assert.Equal(t, exitNotFound, code, stderr)
		assert.Contains(t, stderr, "no such domain")
	}
}
