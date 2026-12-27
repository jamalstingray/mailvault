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

// The listings of endpoints and of API keys are paged the way the listings
// of domains and addresses are. Nothing bounds how many of either an account
// creates, so neither list could stay one response.

// serverWithUser is a server with one registered user, whose id is userID.
func serverWithUser(t *testing.T) (ts *testServer, key, userID string) {
	t.Helper()
	ts = newTestServer(t, Config{})
	key = ts.registerUser(t, "a@b.test")
	status, me := ts.do(t, http.MethodGet, "/v1/me", key, nil)
	require.Equal(t, http.StatusOK, status)
	user, _ := me["user"].(map[string]any)
	userID, _ = user["id"].(string)
	require.NotEmpty(t, userID, "body: %v", me)
	return ts, key, userID
}

func (ts *testServer) list(t *testing.T, key, path string, query url.Values) listedPage {
	t.Helper()
	target := ts.URL + path
	if len(query) > 0 {
		target += "?" + query.Encode()
	}
	return ts.getAddresses(t, key, target)
}

// readPages follows Next-Cursor from the first page of a listing to the last.
func (ts *testServer) readPages(t *testing.T, key, path string, query url.Values) []listedPage {
	t.Helper()
	var pages []listedPage
	for {
		require.Less(t, len(pages), 10000, "the listing never ends")
		page := ts.list(t, key, path, query)
		require.Equal(t, http.StatusOK, page.status, "%s", page.body)
		pages = append(pages, page)
		if page.next == "" {
			return pages
		}
		query = cloneValues(query)
		query.Set("cursor", page.next)
	}
}

func listedNames(pages ...listedPage) []string {
	var out []string
	for _, p := range pages {
		for _, item := range p.items {
			out = append(out, item["name"].(string))
		}
	}
	return out
}

func seededNames(n int) []string {
	out := make([]string, n)
	for i := range out {
		out[i] = fmt.Sprintf("s%04d", i)
	}
	return out
}

func requireValidationError(t *testing.T, page listedPage) errorResponse {
	t.Helper()
	require.Equal(t, http.StatusBadRequest, page.status, "%s", page.body)
	var e errorResponse
	require.NoError(t, json.Unmarshal(page.body, &e))
	assert.Equal(t, codeValidation, e.Error)
	return e
}

// An account with thousands of endpoints is listed whole, a page at a time:
// every endpoint once, oldest first, and no response larger than this
// repository's own client accepts. With urls this long a page is full by
// weight long before it holds the thousand it was asked for.
func TestListEndpoints_ThousandsAreListedAPageAtATime(t *testing.T) {
	const total, urlBytes = 3000, 1500
	ts, key, userID := serverWithUser(t)
	ts.endpoints.seed(userID, total, urlBytes)

	pages := ts.readPages(t, key, "/v1/endpoints", url.Values{"limit": {"1000"}})

	require.Greater(t, len(pages), total/maxPageLimit, "pages ended by weight, not only by count")
	for i, p := range pages {
		assert.LessOrEqual(t, len(p.body), maxPageBytes, "page %d", i)
		assert.LessOrEqual(t, len(p.body), clientResponseCap, "page %d", i)
		assert.NotEmpty(t, p.items, "page %d: a page always moves the listing on", i)
	}
	assert.Equal(t, seededNames(total), listedNames(pages...), "every endpoint once, oldest first")
}

func TestListEndpoints_PagesWithALimitAndACursor(t *testing.T) {
	ts, key, userID := serverWithUser(t)
	ts.endpoints.seed(userID, 25, 40)

	pages := ts.readPages(t, key, "/v1/endpoints", url.Values{"limit": {"10"}})

	require.Len(t, pages, 3)
	assert.Len(t, pages[2].items, 5)
	assert.NotEmpty(t, pages[0].next)
	assert.Empty(t, pages[2].next, "the last page names no next one")
	assert.Equal(t, seededNames(25), listedNames(pages...))

	// A page that happens to be exactly full is not followed by an empty one.
	exact := ts.readPages(t, key, "/v1/endpoints", url.Values{"limit": {"5"}})
	require.Len(t, exact, 5)
	assert.Empty(t, exact[4].next)
}

// The request with no limit still answers with every endpoint in one array.
// It was never a page, so it is never quietly cut down to one: when the list
// does not fit it is refused, with how to read it.
func TestListEndpoints_WithoutALimitAnswersEverythingOrRefuses(t *testing.T) {
	t.Run("everything, while it fits in one response", func(t *testing.T) {
		ts, key, userID := serverWithUser(t)
		ts.endpoints.seed(userID, maxPageLimit, 40)

		page := ts.list(t, key, "/v1/endpoints", nil)

		require.Equal(t, http.StatusOK, page.status, "%s", page.body)
		assert.Len(t, page.items, maxPageLimit)
		assert.Empty(t, page.next)
		assert.LessOrEqual(t, len(page.body), clientResponseCap)
	})

	t.Run("refused, once it does not", func(t *testing.T) {
		ts, key, userID := serverWithUser(t)
		ts.endpoints.seed(userID, maxPageLimit+1, 40)

		e := requireValidationError(t, ts.list(t, key, "/v1/endpoints", nil))

		assert.Contains(t, e.Message, "limit", "the message says how to read the list")
	})

	t.Run("an account with none", func(t *testing.T) {
		ts, key, _ := serverWithUser(t)

		page := ts.list(t, key, "/v1/endpoints", nil)

		require.Equal(t, http.StatusOK, page.status)
		assert.JSONEq(t, "[]", string(page.body), "an empty list is an array, not null")
	})
}

// ?name= asks for the endpoint of one name, which is how a client finds an
// endpoint without reading the list.
func TestListEndpoints_FindsOneEndpointByName(t *testing.T) {
	ts, key, userID := serverWithUser(t)
	ts.endpoints.seed(userID, 30, 40)

	page := ts.list(t, key, "/v1/endpoints", url.Values{"name": {"s0017"}})

	require.Equal(t, http.StatusOK, page.status, "%s", page.body)
	assert.Equal(t, []string{"s0017"}, listedNames(page))
	assert.Empty(t, page.next)

	none := ts.list(t, key, "/v1/endpoints", url.Values{"name": {"nobody"}})
	require.Equal(t, http.StatusOK, none.status)
	assert.JSONEq(t, "[]", string(none.body))

	// A name is matched whole and as written, not as a prefix or folded.
	for _, near := range []string{"s001", "S0017", "s0017 "} {
		got := ts.list(t, key, "/v1/endpoints", url.Values{"name": {near}})
		require.Equal(t, http.StatusOK, got.status)
		assert.Empty(t, got.items, "name %q", near)
	}
}

// A cursor sent with a name still means "past this place": the one endpoint
// the name selects is listed before it and not after.
func TestListEndpoints_ANameWithACursorListsOnlyWhatLiesPastIt(t *testing.T) {
	ts, key, userID := serverWithUser(t)
	ts.endpoints.seed(userID, 10, 40)
	first := ts.list(t, key, "/v1/endpoints", url.Values{"limit": {"5"}})
	require.NotEmpty(t, first.next, "the cursor of the place after s0004")

	before := ts.list(t, key, "/v1/endpoints", url.Values{"name": {"s0002"}, "cursor": {first.next}})
	after := ts.list(t, key, "/v1/endpoints", url.Values{"name": {"s0007"}, "cursor": {first.next}})

	require.Equal(t, http.StatusOK, before.status)
	assert.Empty(t, before.items)
	assert.Equal(t, []string{"s0007"}, listedNames(after))
}

func TestListEndpoints_RefusesAQueryItCannotRead(t *testing.T) {
	ts, key, userID := serverWithUser(t)
	ts.endpoints.seed(userID, 3, 40)

	for name, query := range map[string]string{
		"an empty name":           "name=",
		"a limit of zero":         "limit=0",
		"a limit not a number":    "limit=ten",
		"a cursor it never gave":  "cursor=not-one-of-ours",
		"a query it cannot parse": "name=%zz",
	} {
		t.Run(name, func(t *testing.T) {
			e := requireValidationError(t, ts.getAddresses(t, key, ts.URL+"/v1/endpoints?"+query))
			assert.NotEmpty(t, e.Message)
		})
	}
}

// One account's listing never carries another's endpoints, whatever the
// cursor or the name.
func TestListEndpoints_AreScopedToTheirOwner(t *testing.T) {
	ts, key, userID := serverWithUser(t)
	ts.endpoints.seed(userID, 5, 40)
	other := ts.registerUser(t, "other@b.test")

	page := ts.list(t, other, "/v1/endpoints", url.Values{"limit": {"100"}})
	require.Equal(t, http.StatusOK, page.status)
	assert.Empty(t, page.items)

	named := ts.list(t, other, "/v1/endpoints", url.Values{"name": {"s0001"}})
	require.Equal(t, http.StatusOK, named.status)
	assert.Empty(t, named.items)

	mine := ts.list(t, key, "/v1/endpoints", url.Values{"limit": {"100"}})
	assert.Len(t, mine.items, 5)
}

// An account with ten thousand keys is listed whole, a page at a time: every
// key once, oldest first, and never the plaintext of one.
func TestListKeys_TenThousandKeysAreListedAPageAtATime(t *testing.T) {
	const total = 10000
	ts, key, userID := serverWithUser(t)
	ts.accounts.seedKeys(userID, total)

	pages := ts.readPages(t, key, "/v1/keys", url.Values{"limit": {"1000"}})

	require.Greater(t, len(pages), 1)
	for i, p := range pages {
		assert.LessOrEqual(t, len(p.body), maxPageBytes, "page %d", i)
		assert.NotEmpty(t, p.items, "page %d: a page always moves the listing on", i)
		assert.NotContains(t, string(p.body), "api_key", "page %d: a listing never carries a plaintext", i)
	}
	// The key the account registered with is the oldest, then the rest.
	names := listedNames(pages...)
	require.Len(t, names, total+1)
	assert.Equal(t, seededNames(total), names[1:], "every key once, oldest first")
}

func TestListKeys_WithoutALimitAnswersEverythingOrRefuses(t *testing.T) {
	t.Run("everything, while it fits in one response", func(t *testing.T) {
		ts, key, userID := serverWithUser(t)
		ts.accounts.seedKeys(userID, maxPageLimit-1) // and the one registered with

		page := ts.list(t, key, "/v1/keys", nil)

		require.Equal(t, http.StatusOK, page.status, "%s", page.body)
		assert.Len(t, page.items, maxPageLimit)
		assert.Empty(t, page.next)
	})

	t.Run("refused, once it does not", func(t *testing.T) {
		ts, key, userID := serverWithUser(t)
		ts.accounts.seedKeys(userID, maxPageLimit)

		e := requireValidationError(t, ts.list(t, key, "/v1/keys", nil))

		assert.Contains(t, e.Message, "limit", "the message says how to read the list")
	})
}

func TestListKeys_RefusesAQueryItCannotRead(t *testing.T) {
	ts, key, _ := serverWithUser(t)

	for name, query := range map[string]string{
		"a limit of zero":         "limit=0",
		"a limit not a number":    "limit=ten",
		"a cursor it never gave":  "cursor=not-one-of-ours",
		"a query it cannot parse": "limit=%zz",
	} {
		t.Run(name, func(t *testing.T) {
			e := requireValidationError(t, ts.getAddresses(t, key, ts.URL+"/v1/keys?"+query))
			assert.NotEmpty(t, e.Message)
		})
	}
}

// One account's listing never carries another's keys, whatever the cursor.
func TestListKeys_AreScopedToTheirOwner(t *testing.T) {
	ts, key, userID := serverWithUser(t)
	ts.accounts.seedKeys(userID, 6)
	other := ts.registerUser(t, "other@b.test")
	mine := ts.list(t, key, "/v1/keys", url.Values{"limit": {"3"}})
	require.NotEmpty(t, mine.next)

	theirs := ts.list(t, other, "/v1/keys", url.Values{"limit": {"100"}, "cursor": {mine.next}})

	require.Equal(t, http.StatusOK, theirs.status)
	assert.Empty(t, theirs.items, "the other account's one key was created before that place, and these are not its")
	all := ts.list(t, other, "/v1/keys", url.Values{"limit": {"100"}})
	assert.Len(t, all.items, 1)
}
