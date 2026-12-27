package api

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// domainServer is a server whose one user has claimed n domains,
// s0000.test onwards.
func domainServer(t *testing.T, n int) (ts *testServer, key string) {
	t.Helper()
	ts = newTestServer(t, Config{})
	key = ts.registerUser(t, "a@b.test")
	status, me := ts.do(t, http.MethodGet, "/v1/me", key, nil)
	require.Equal(t, http.StatusOK, status)
	user, _ := me["user"].(map[string]any)
	id, _ := user["id"].(string)
	require.NotEmpty(t, id, "body: %v", me)
	ts.routing.seedDomains(id, n)
	return ts, key
}

func (ts *testServer) listDomains(t *testing.T, key string, query url.Values) listedPage {
	t.Helper()
	target := ts.URL + "/v1/domains"
	if len(query) > 0 {
		target += "?" + query.Encode()
	}
	return ts.getAddresses(t, key, target)
}

// readDomainPages follows Next-Cursor from the first page to the last.
func (ts *testServer) readDomainPages(t *testing.T, key string, query url.Values) []listedPage {
	t.Helper()
	var pages []listedPage
	for {
		require.Less(t, len(pages), 10000, "the listing never ends")
		page := ts.listDomains(t, key, query)
		require.Equal(t, http.StatusOK, page.status, "%s", page.body)
		pages = append(pages, page)
		if page.next == "" {
			return pages
		}
		query = cloneValues(query)
		query.Set("cursor", page.next)
	}
}

func domainNames(pages ...listedPage) []string {
	var out []string
	for _, p := range pages {
		for _, d := range p.items {
			out = append(out, d["domain"].(string))
		}
	}
	return out
}

func seededDomainNames(n int) []string {
	out := make([]string, n)
	for i := range out {
		out[i] = fmt.Sprintf("s%04d.test", i)
	}
	return out
}

// An account with ten thousand domains is listed whole, a page at a time:
// every domain once, in order, and no response larger than this
// repository's own client accepts. The list used to be one response, which
// that client refused from a few thousand domains on.
func TestListDomains_TenThousandDomainsAreListedAPageAtATime(t *testing.T) {
	const total = 10000
	ts, key := domainServer(t, total)

	pages := ts.readDomainPages(t, key, url.Values{"limit": {"1000"}})

	require.Greater(t, len(pages), 1)
	for i, p := range pages {
		assert.LessOrEqual(t, len(p.body), maxPageBytes, "page %d", i)
		assert.LessOrEqual(t, len(p.body), clientResponseCap, "page %d", i)
		assert.NotEmpty(t, p.items, "page %d: a page always moves the listing on", i)
	}
	assert.Equal(t, seededDomainNames(total), domainNames(pages...), "every domain once, in order")
}

func TestListDomains_PagesWithALimitAndACursor(t *testing.T) {
	ts, key := domainServer(t, 25)

	pages := ts.readDomainPages(t, key, url.Values{"limit": {"10"}})

	require.Len(t, pages, 3)
	assert.Len(t, pages[2].items, 5)
	assert.NotEmpty(t, pages[0].next)
	assert.Empty(t, pages[2].next, "the last page names no next one")
	assert.Equal(t, seededDomainNames(25), domainNames(pages...))

	// A page that happens to be exactly full is not followed by an empty one.
	exact := ts.readDomainPages(t, key, url.Values{"limit": {"5"}})
	require.Len(t, exact, 5)
	assert.Empty(t, exact[4].next)
}

// The request with no limit still answers with every domain in one array.
// It was never a page, so it is never quietly cut down to one: when the
// list does not fit it is refused, with how to read it.
func TestListDomains_WithoutALimitAnswersEverythingOrRefuses(t *testing.T) {
	t.Run("everything, while it fits in one response", func(t *testing.T) {
		ts, key := domainServer(t, maxPageLimit)

		page := ts.listDomains(t, key, nil)

		require.Equal(t, http.StatusOK, page.status, "%s", page.body)
		assert.Len(t, page.items, maxPageLimit)
		assert.Empty(t, page.next)
		assert.LessOrEqual(t, len(page.body), clientResponseCap)
	})

	t.Run("refused, once it does not", func(t *testing.T) {
		ts, key := domainServer(t, maxPageLimit+1)

		page := ts.listDomains(t, key, nil)

		require.Equal(t, http.StatusBadRequest, page.status, "%s", page.body)
		var e errorResponse
		require.NoError(t, json.Unmarshal(page.body, &e))
		assert.Equal(t, codeValidation, e.Error)
		assert.Contains(t, e.Message, "limit", "the message says how to read the list")
	})

	t.Run("an account with none", func(t *testing.T) {
		ts, key := domainServer(t, 0)

		page := ts.listDomains(t, key, nil)

		require.Equal(t, http.StatusOK, page.status)
		assert.JSONEq(t, "[]", string(page.body), "an empty list is an array, not null")
	})
}

// ?name= asks for the claim on one name, which is how a client finds a
// domain without reading the list.
func TestListDomains_FindsOneDomainByName(t *testing.T) {
	ts, key := domainServer(t, 30)

	page := ts.listDomains(t, key, url.Values{"name": {"s0017.test"}})

	require.Equal(t, http.StatusOK, page.status, "%s", page.body)
	assert.Equal(t, []string{"s0017.test"}, domainNames(page))
	queries := ts.routing.domainQueries()
	require.NotEmpty(t, queries)
	last := queries[len(queries)-1]
	require.NotNil(t, last.Name, "the name reaches the use case as a filter, not as a search of the list")
	assert.Equal(t, "s0017.test", *last.Name)

	none := ts.listDomains(t, key, url.Values{"name": {"nobody.test"}})
	require.Equal(t, http.StatusOK, none.status)
	assert.JSONEq(t, "[]", string(none.body))
}

// The answer to ?name= says how the name asked for is stored, which is what
// lets a client ask in Unicode, or in capitals, without a copy of the rule
// that turns one into the other: it compares the domain it got with this.
func TestListDomains_SaysHowTheNameAskedForIsStored(t *testing.T) {
	ts, key := domainServer(t, 3)
	normalized := func(query url.Values) (status int, header string, present bool) {
		req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, ts.URL+"/v1/domains?"+query.Encode(), nil)
		require.NoError(t, err)
		req.Header.Set("Authorization", "Bearer "+key)
		resp, err := ts.Client().Do(req)
		require.NoError(t, err)
		defer func() { _ = resp.Body.Close() }()
		_, present = resp.Header["Normalized-Name"]
		return resp.StatusCode, resp.Header.Get("Normalized-Name"), present
	}

	for asked, stored := range map[string]string{
		"s0001.test":          "s0001.test",
		" S0001.TEST. ":       "s0001.test",
		"bücher.test":         "xn--bcher-kva.test",
		"BÜCHER.TEST.":        "xn--bcher-kva.test",
		"bu\u0308cher.test":   "xn--bcher-kva.test",
		"XN--BCHER-KVA.TEST":  "xn--bcher-kva.test",
		"nobody-has.this.one": "nobody-has.this.one",
	} {
		t.Run(asked, func(t *testing.T) {
			status, header, _ := normalized(url.Values{"name": {asked}, "limit": {"1"}})

			require.Equal(t, http.StatusOK, status)
			assert.Equal(t, stored, header)
			queries := ts.routing.domainQueries()
			last := queries[len(queries)-1]
			require.NotNil(t, last.Name)
			assert.Equal(t, stored, *last.Name, "the claim is looked up under the name the header gives")
		})
	}

	// Nothing was narrowed, so there is no name to give.
	status, _, present := normalized(url.Values{"limit": {"1"}})
	require.Equal(t, http.StatusOK, status)
	assert.False(t, present)

	// A name no domain could have is refused, as adding it is.
	status, _, present = normalized(url.Values{"name": {"example..com"}})
	assert.Equal(t, http.StatusBadRequest, status)
	assert.False(t, present)
}

func TestListDomains_RefusesAQueryItCannotRead(t *testing.T) {
	ts, key := domainServer(t, 3)

	for name, query := range map[string]string{
		"an empty name":           "name=",
		"a name with a space":     "name=exa%20mple.com",
		"a name with two dots":    "name=example..com",
		"a name with another dot": "name=example.com%E3%80%82",
		"a limit of zero":         "limit=0",
		"a limit not a number":    "limit=ten",
		"a cursor it never gave":  "cursor=not-one-of-ours",
		"a query it cannot parse": "name=%zz",
	} {
		t.Run(name, func(t *testing.T) {
			page := ts.getAddresses(t, key, ts.URL+"/v1/domains?"+query)

			require.Equal(t, http.StatusBadRequest, page.status, "%s", page.body)
			var e errorResponse
			require.NoError(t, json.Unmarshal(page.body, &e))
			assert.Equal(t, codeValidation, e.Error)
		})
	}
}

// One account's listing never carries another's domains, whatever the
// cursor or the name.
func TestListDomains_AreScopedToTheirOwner(t *testing.T) {
	ts, key := domainServer(t, 5)
	other := ts.registerUser(t, "other@b.test")

	page := ts.listDomains(t, other, url.Values{"limit": {"100"}})
	require.Equal(t, http.StatusOK, page.status)
	assert.Empty(t, page.items)

	named := ts.listDomains(t, other, url.Values{"name": {"s0001.test"}})
	require.Equal(t, http.StatusOK, named.status)
	assert.Empty(t, named.items)

	mine := ts.listDomains(t, key, url.Values{"limit": {"100"}})
	assert.Len(t, mine.items, 5)
}
