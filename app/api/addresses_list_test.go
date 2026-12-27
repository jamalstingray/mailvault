package api

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/mailvault/mailvault/domain/routing"
	"github.com/mailvault/mailvault/internal/listing"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// clientResponseCap is the most one response may weigh before this
// repository's own client refuses it: maxResponseBytes in pkg/mailvault.
const clientResponseCap = 1 << 20

// listedPage is one answer to GET /v1/addresses.
type listedPage struct {
	status int
	body   []byte
	items  []map[string]any
	next   string // the Next-Cursor header
}

func (ts *testServer) listAddresses(t *testing.T, key string, query url.Values) listedPage {
	t.Helper()
	target := ts.URL + "/v1/addresses"
	if len(query) > 0 {
		target += "?" + query.Encode()
	}
	return ts.getAddresses(t, key, target)
}

func (ts *testServer) getAddresses(t *testing.T, key, target string) listedPage {
	t.Helper()
	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, target, nil)
	require.NoError(t, err)
	req.Header.Set("Authorization", "Bearer "+key)
	resp, err := ts.Client().Do(req)
	require.NoError(t, err)
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(resp.Body)
	require.NoError(t, err)

	page := listedPage{status: resp.StatusCode, body: body, next: resp.Header.Get("Next-Cursor")}
	if resp.StatusCode == http.StatusOK {
		require.NoError(t, json.Unmarshal(body, &page.items), "a listing is a JSON array: %s", body)
	}
	return page
}

// readAddressPages follows Next-Cursor from the first page to the last.
func (ts *testServer) readAddressPages(t *testing.T, key string, query url.Values) []listedPage {
	t.Helper()
	var pages []listedPage
	for {
		require.Less(t, len(pages), 10000, "the listing never ends")
		page := ts.listAddresses(t, key, query)
		require.Equal(t, http.StatusOK, page.status, "%s", page.body)
		pages = append(pages, page)
		if page.next == "" {
			return pages
		}
		query = cloneValues(query)
		query.Set("cursor", page.next)
	}
}

func cloneValues(v url.Values) url.Values {
	out := url.Values{}
	for k, vs := range v {
		out[k] = append([]string(nil), vs...)
	}
	return out
}

func localParts(pages ...listedPage) []string {
	var out []string
	for _, p := range pages {
		for _, a := range p.items {
			out = append(out, a["local_part"].(string))
		}
	}
	return out
}

func seededLocalParts(n int) []string {
	out := make([]string, n)
	for i := range out {
		out[i] = fmt.Sprintf("s%04d", i)
	}
	return out
}

// seededServer is a server whose one user owns one domain with n aliases.
func seededServer(t *testing.T, n int, destinations ...string) (ts *testServer, key, domainID string) {
	t.Helper()
	ts = newTestServer(t, Config{})
	key = ts.registerUser(t, "a@b.test")
	domainID = ts.addDomain(t, key, "example.com")
	if len(destinations) == 0 {
		destinations = []string{"me@dest.test"}
	}
	ts.routing.seedAddresses(domainID, n, destinations)
	return ts, key, domainID
}

// Asking for a page gets a page, and the header that says where the next
// one starts. The body stays the array it has always been.
func TestListAddresses_PagesWithALimitAndACursor(t *testing.T) {
	const total = 25
	ts, key, _ := seededServer(t, total)

	pages := ts.readAddressPages(t, key, url.Values{"limit": {"10"}})

	require.Len(t, pages, 3)
	assert.Len(t, pages[0].items, 10)
	assert.Len(t, pages[1].items, 10)
	assert.Len(t, pages[2].items, 5)
	assert.NotEmpty(t, pages[0].next)
	assert.NotEqual(t, pages[0].next, pages[1].next)
	assert.Empty(t, pages[2].next, "the last page names no next one")
	assert.Equal(t, seededLocalParts(total), localParts(pages...), "every address once, in order")
}

// A page that happens to be exactly full is not followed by an empty one.
func TestListAddresses_AFullLastPageNamesNoNextPage(t *testing.T) {
	ts, key, _ := seededServer(t, 20)

	pages := ts.readAddressPages(t, key, url.Values{"limit": {"10"}})

	require.Len(t, pages, 2)
	assert.Len(t, pages[1].items, 10)
	assert.Empty(t, pages[1].next)
}

// The request every existing client makes, with no limit, still answers
// with every address in one array. It was never a page, so it is never
// quietly cut down to one.
func TestListAddresses_WithoutALimitAnswersEverythingOrRefuses(t *testing.T) {
	t.Run("everything, while it fits in one response", func(t *testing.T) {
		ts, key, _ := seededServer(t, maxPageLimit)

		page := ts.listAddresses(t, key, nil)

		require.Equal(t, http.StatusOK, page.status, "%s", page.body)
		assert.Len(t, page.items, maxPageLimit)
		assert.Empty(t, page.next)
		assert.LessOrEqual(t, len(page.body), clientResponseCap)
	})

	t.Run("refused, once it does not", func(t *testing.T) {
		ts, key, _ := seededServer(t, maxPageLimit+1)

		page := ts.listAddresses(t, key, nil)

		require.Equal(t, http.StatusBadRequest, page.status, "%s", page.body)
		var e errorResponse
		require.NoError(t, json.Unmarshal(page.body, &e))
		assert.Equal(t, codeValidation, e.Error)
		assert.Contains(t, e.Message, "limit", "the message says how to read the list")
		assert.Empty(t, page.next)

		// And the same account, asked a page at a time, is listed whole.
		pages := ts.readAddressPages(t, key, url.Values{"limit": {"400"}})
		assert.Equal(t, seededLocalParts(maxPageLimit+1), localParts(pages...))
	})
}

// A limit bounds the count; it does not bound the bytes, and an address
// can be large. A page ends early instead of growing past what a client
// will accept, and the cursor carries on from wherever it ended.
func TestListAddresses_APageOfLargeAddressesEndsBeforeItOutgrowsAResponse(t *testing.T) {
	// Ten destinations near the size a request body allows: tens of
	// kilobytes an address.
	var destinations []string
	for i := range routing.MaxDestinations {
		destinations = append(destinations, strings.Repeat("x", 6000)+fmt.Sprintf("%d@dest.test", i))
	}
	const total = 60
	ts, key, _ := seededServer(t, total, destinations...)

	pages := ts.readAddressPages(t, key, url.Values{"limit": {"1000"}})

	require.Greater(t, len(pages), 1, "sixty of these do not fit one response")
	for i, p := range pages {
		assert.LessOrEqual(t, len(p.body), maxPageBytes, "page %d", i)
		assert.LessOrEqual(t, len(p.body), clientResponseCap, "page %d", i)
		assert.NotEmpty(t, p.items, "page %d: a page always moves the listing on", i)
	}
	assert.Equal(t, seededLocalParts(total), localParts(pages...), "every address once, in order")

	// The request with no limit cannot be answered whole, so it is refused.
	assert.Equal(t, http.StatusBadRequest, ts.listAddresses(t, key, nil).status)
}

func TestListAddresses_AskingForMoreThanTheMaximumGetsTheMaximum(t *testing.T) {
	ts, key, _ := seededServer(t, maxPageLimit+5)

	page := ts.listAddresses(t, key, url.Values{"limit": {"1000000"}})

	require.Equal(t, http.StatusOK, page.status, "%s", page.body)
	assert.Len(t, page.items, maxPageLimit)
	assert.NotEmpty(t, page.next)
}

func TestListAddresses_PassesTheFiltersOn(t *testing.T) {
	ts, key, domainID := seededServer(t, 3)

	page := ts.listAddresses(t, key, url.Values{"domain": {domainID}, "local_part": {"Hi"}, "catch_all": {"false"}})
	require.Equal(t, http.StatusOK, page.status, "%s", page.body)

	q := ts.routing.listQuery()
	require.NotNil(t, q.DomainID)
	assert.Equal(t, domainID, *q.DomainID)
	require.NotNil(t, q.LocalPart)
	assert.Equal(t, "Hi", *q.LocalPart, "normalising a local part is the use case's, as it is when one is created")
	require.NotNil(t, q.CatchAll)
	assert.False(t, *q.CatchAll)
	assert.Nil(t, q.After)

	page = ts.listAddresses(t, key, url.Values{"catch_all": {"true"}})
	require.Equal(t, http.StatusOK, page.status, "%s", page.body)
	q = ts.routing.listQuery()
	assert.Nil(t, q.DomainID)
	assert.Nil(t, q.LocalPart)
	require.NotNil(t, q.CatchAll)
	assert.True(t, *q.CatchAll)
}

// A parameter that cannot be read is refused, never dropped: a listing
// that ignored its filter, or its place, would answer a different question
// from the one asked and look like the answer to it.
func TestListAddresses_RefusesAQueryItCannotRead(t *testing.T) {
	ts, key, _ := seededServer(t, 3)
	cursor := func(s string) string { return base64.RawURLEncoding.EncodeToString([]byte(s)) }
	id := "00000000-0000-4000-8000-000000000001"

	tests := map[string]string{
		"limit of zero":                   "limit=0",
		"negative limit":                  "limit=-5",
		"limit that is not a number":      "limit=ten",
		"limit with a fraction":           "limit=1.5",
		"catch_all that is not a boolean": "catch_all=maybe",
		"catch_all as a number":           "catch_all=1",
		"empty local part":                "local_part=",
		"cursor that is not base64":       "limit=2&cursor=%21%21%21",
		"cursor with padding":             "limit=2&cursor=" + base64.URLEncoding.EncodeToString([]byte("1."+id)),
		"cursor with no id":               "limit=2&cursor=" + cursor("1767225600000000"),
		"cursor with no time":             "limit=2&cursor=" + cursor("."+id),
		"cursor whose time is words":      "limit=2&cursor=" + cursor("yesterday."+id),
		"cursor whose id is not one":      "limit=2&cursor=" + cursor("1767225600000000.not-an-id"),
		"cursor whose id is uppercase":    "limit=2&cursor=" + cursor("1767225600000000."+strings.ToUpper("00000000-0000-4000-8000-00000000000a")),
		"cursor with something after":     "limit=2&cursor=" + cursor("1767225600000000."+id+".more"),
		"cursor before any calendar":      "limit=2&cursor=" + cursor("-9223372036854775808."+id),
		"cursor after any calendar":       "limit=2&cursor=" + cursor("9223372036854775807."+id),
		"cursor holding a NUL":            "limit=2&cursor=" + cursor("1767225600000000."+id[:35]+"\x00"),
		"query that does not decode":      "limit=2&domain=%zz",
	}
	for name, rawQuery := range tests {
		t.Run(name, func(t *testing.T) {
			page := ts.getAddresses(t, key, ts.URL+"/v1/addresses?"+rawQuery)

			require.Equal(t, http.StatusBadRequest, page.status, "%s", page.body)
			var e errorResponse
			require.NoError(t, json.Unmarshal(page.body, &e))
			assert.Equal(t, codeValidation, e.Error)
			assert.NotEmpty(t, e.Message)
		})
	}
}

// The cursor is a place: a creation time to the microsecond, which is what
// the database keeps, and an id. Losing either digit of it would resume
// somewhere else.
func TestAddressCursor_RoundTripsAPlaceExactly(t *testing.T) {
	places := []listing.Position{
		{CreatedAt: time.Date(2026, 9, 7, 10, 0, 0, 123456000, time.UTC), ID: "0f8fad5b-d9cb-469f-a165-70867728950e"},
		{CreatedAt: time.Date(1999, 12, 31, 23, 59, 59, 999999000, time.UTC), ID: "00000000-0000-0000-0000-000000000000"},
		{CreatedAt: time.Date(2026, 9, 7, 7, 0, 0, 1000, time.FixedZone("", -3*3600)), ID: "ffffffff-ffff-ffff-ffff-ffffffffffff"},
	}
	for _, want := range places {
		got, ok := decodeCursor(encodeCursor(want))

		require.True(t, ok)
		assert.True(t, want.CreatedAt.Equal(got.CreatedAt), "%s != %s", want.CreatedAt, got.CreatedAt)
		assert.Equal(t, want.ID, got.ID)
	}
}
