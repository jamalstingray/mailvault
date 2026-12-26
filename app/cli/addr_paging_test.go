package cli

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strings"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// addressListing is one answer the server gave to GET /v1/addresses.
type addressListing struct {
	query url.Values
	bytes int
	count int // addresses in the body
}

// recordAddressListings fronts the harness's server and keeps every answer
// to a listing of addresses. dropFilters, when set, removes those query
// parameters before the server sees them: a server from before it knew them.
func (h *harness) recordAddressListings(t *testing.T, dropFilters ...string) (apiURL string, listings func() []addressListing) {
	t.Helper()
	target, err := url.Parse(h.srv.URL)
	require.NoError(t, err)

	var mu sync.Mutex
	var seen []addressListing
	forward := &httputil.ReverseProxy{Rewrite: func(pr *httputil.ProxyRequest) {
		pr.SetURL(target)
		if pr.Out.URL.Path != "/v1/addresses" || len(dropFilters) == 0 {
			return
		}
		q := pr.Out.URL.Query()
		for _, name := range dropFilters {
			q.Del(name)
		}
		pr.Out.URL.RawQuery = q.Encode()
	}}
	forward.ModifyResponse = func(resp *http.Response) error {
		r := resp.Request
		if r.Method != http.MethodGet || r.URL.Path != "/v1/addresses" {
			return nil
		}
		body, err := httputil.DumpResponse(resp, true)
		if err != nil {
			return err
		}
		_, payload, _ := strings.Cut(string(body), "\r\n\r\n")
		var items []json.RawMessage
		_ = json.Unmarshal([]byte(payload), &items)
		mu.Lock()
		seen = append(seen, addressListing{query: r.URL.Query(), bytes: len(payload), count: len(items)})
		mu.Unlock()
		return nil
	}
	srv := newProxyServer(t, forward)
	return srv, func() []addressListing {
		mu.Lock()
		defer mu.Unlock()
		return append([]addressListing(nil), seen...)
	}
}

// sdkResponseCap is the most one response may weigh before the client
// refuses it: pkg/mailvault's maxResponseBytes.
const sdkResponseCap = 1 << 20

// An account with more addresses than one response may carry is listed
// whole: every address once, none missing, in the order they were created,
// and without any single response growing past what the client accepts.
func TestAddrList_ListsEveryAddressOfAnAccountTooLargeForOneResponse(t *testing.T) {
	const aliases = 5000
	h := newHarness(t)
	domainID := setupDomain(t, h)
	h.store.SeedAliases(domainID, aliases)
	apiURL, listings := h.recordAddressListings(t)

	code, stdout, stderr := h.run(t, "--api-url", apiURL, "--output", "json", "addr", "list")
	require.Equal(t, 0, code, stderr)

	var got []struct {
		ID        string  `json:"id"`
		LocalPart *string `json:"local_part"`
	}
	require.NoError(t, json.Unmarshal([]byte(stdout), &got))
	require.Len(t, got, aliases, "every address is listed")
	ids := map[string]bool{}
	for i, a := range got {
		require.NotNil(t, a.LocalPart)
		require.Equal(t, fmt.Sprintf("a%05d", i), *a.LocalPart, "position %d: in the order created, none skipped, none repeated", i)
		require.False(t, ids[a.ID], "address %s is listed twice", a.ID)
		ids[a.ID] = true
	}

	seen := listings()
	require.Greater(t, len(seen), 1, "a list this long takes more than one response")
	for _, l := range seen {
		assert.LessOrEqual(t, l.bytes, sdkResponseCap, "one response, %d addresses", l.count)
	}

	// The table is the same listing.
	code, stdout, stderr = h.run(t, "--api-url", apiURL, "addr", "list")
	require.Equal(t, 0, code, stderr)
	assert.Equal(t, aliases+1, strings.Count(strings.TrimSpace(stdout), "\n")+1, "a header and one row per address")
}

// Naming one address asks the server for that address. It used to download
// every address of the domain and search them, which stopped working once
// the domain outgrew one response.
func TestAddrShow_FindsOneAddressWithoutDownloadingItsDomain(t *testing.T) {
	const aliases = 5000
	h := newHarness(t)
	domainID := setupDomain(t, h)
	h.store.SeedAliases(domainID, aliases)
	addEndpoint(t, h, "prod")
	code, _, stderr := h.run(t, "addr", "add", "@example.com", "--endpoint", "prod")
	require.Equal(t, 0, code, stderr)

	tests := []struct {
		arg       string
		localPart *string
	}{
		{"a00000@example.com", new("a00000")},
		{"a04321@example.com", new("a04321")},
		{"A04999@Example.COM", new("a04999")},
		{"@example.com", nil},
	}
	for _, tt := range tests {
		t.Run(tt.arg, func(t *testing.T) {
			apiURL, listings := h.recordAddressListings(t)

			code, stdout, stderr := h.run(t, "--api-url", apiURL, "--output", "json", "addr", "show", tt.arg)
			require.Equal(t, 0, code, stderr)

			var a struct {
				LocalPart *string `json:"local_part"`
				Domain    string  `json:"domain"`
			}
			require.NoError(t, json.Unmarshal([]byte(stdout), &a))
			assert.Equal(t, tt.localPart, a.LocalPart)
			assert.Equal(t, "example.com", a.Domain)

			for _, l := range listings() {
				assert.LessOrEqual(t, l.count, 1, "the server is asked for one address, not for a list to search: %v", l.query)
			}
		})
	}

	t.Run("an address that does not exist", func(t *testing.T) {
		apiURL, listings := h.recordAddressListings(t)

		code, _, stderr := h.run(t, "--api-url", apiURL, "addr", "show", "nobody@example.com")

		assert.Equal(t, 4, code, stderr)
		assert.Contains(t, stderr, "no such address")
		for _, l := range listings() {
			assert.Zero(t, l.count, "%v", l.query)
		}
	})
}

// A server from before the filters existed ignores them and answers with the
// whole domain. The address named is still the one found: taking whatever
// came back first would edit or delete somebody else's alias.
func TestAddrShow_AServerThatIgnoresTheFiltersStillFindsTheAddressNamed(t *testing.T) {
	h := newHarness(t)
	setupDomain(t, h)
	addEndpoint(t, h, "prod")
	for _, args := range [][]string{
		{"addr", "add", "first@example.com", "--to", "you@gmail.com"},
		{"addr", "add", "@example.com", "--endpoint", "prod"},
		{"addr", "add", "last@example.com", "--to", "you@gmail.com"},
	} {
		code, _, stderr := h.run(t, args...)
		require.Equal(t, 0, code, stderr)
	}
	apiURL, listings := h.recordAddressListings(t, "local_part", "catch_all", "limit", "cursor")

	for arg, want := range map[string]*string{
		"last@example.com": new("last"),
		"@example.com":     nil,
	} {
		code, stdout, stderr := h.run(t, "--api-url", apiURL, "--output", "json", "addr", "show", arg)
		require.Equal(t, 0, code, stderr)
		var a struct {
			LocalPart *string `json:"local_part"`
		}
		require.NoError(t, json.Unmarshal([]byte(stdout), &a))
		assert.Equal(t, want, a.LocalPart, arg)
	}

	code, _, stderr := h.run(t, "--api-url", apiURL, "addr", "show", "nobody@example.com")
	assert.Equal(t, 4, code, stderr)
	require.NotEmpty(t, listings())
	for _, l := range listings() {
		assert.Equal(t, 3, l.count, "the server under test answered with the whole domain")
	}
}
