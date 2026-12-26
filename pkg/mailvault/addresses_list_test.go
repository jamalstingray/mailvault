package mailvault

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// pagingServer answers GET /v1/addresses the way the API does: a JSON array
// of at most pageSize addresses, and a Next-Cursor header while more remain.
// The cursor is the index to resume from, which is all a client may assume
// of one: that it comes back as it was given.
type pagingServer struct {
	*httptest.Server
	addresses []Address
	pageSize  int

	// answer, when set, replaces the paging above for one request.
	answer func(w http.ResponseWriter, r *http.Request) bool

	mu      sync.Mutex
	queries []url.Values
}

func newPagingServer(t *testing.T, addresses []Address, pageSize int) *pagingServer {
	t.Helper()
	p := &pagingServer{addresses: addresses, pageSize: pageSize}
	p.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p.mu.Lock()
		p.queries = append(p.queries, r.URL.Query())
		p.mu.Unlock()
		if r.URL.Path != "/v1/addresses" {
			http.NotFound(w, r)
			return
		}
		if p.answer != nil && p.answer(w, r) {
			return
		}

		start := 0
		if c := r.URL.Query().Get("cursor"); c != "" {
			n, err := strconv.Atoi(c)
			if !assert.NoError(t, err, "the cursor is sent back as it was given") {
				return
			}
			start = n
		}
		end := min(start+p.pageSize, len(p.addresses))
		if end < len(p.addresses) {
			w.Header().Set("Next-Cursor", strconv.Itoa(end))
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(p.addresses[start:end])
	}))
	t.Cleanup(p.Close)
	return p
}

func (p *pagingServer) client(t *testing.T) *Client {
	t.Helper()
	c, err := New(p.URL, WithAPIKey("k"), WithHTTPClient(p.Client()))
	require.NoError(t, err)
	return c
}

func (p *pagingServer) seen() []url.Values {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]url.Values(nil), p.queries...)
}

func aliases(n int) []Address {
	out := make([]Address, n)
	for i := range out {
		lp := fmt.Sprintf("a%03d", i)
		out[i] = Address{ID: fmt.Sprintf("id-%03d", i), DomainID: "d1", Domain: "example.com", LocalPart: &lp}
	}
	return out
}

func idsOf(as []Address) []string {
	out := make([]string, len(as))
	for i, a := range as {
		out[i] = a.ID
	}
	return out
}

func TestListAddressesPage_SendsWhatWasAskedAndReturnsWhereTheNextPageStarts(t *testing.T) {
	srv := newPagingServer(t, aliases(5), 2)
	c := srv.client(t)

	page, err := c.ListAddressesPage(context.Background(), ListAddressesOptions{
		DomainID: "d1", LocalPart: "hi", CatchAll: new(false), Limit: 2, Cursor: "2",
	})

	require.NoError(t, err)
	assert.Equal(t, []string{"id-002", "id-003"}, idsOf(page.Addresses))
	assert.Equal(t, "4", page.NextCursor)
	require.Len(t, srv.seen(), 1)
	assert.Equal(t, url.Values{
		"domain": {"d1"}, "local_part": {"hi"}, "catch_all": {"false"}, "limit": {"2"}, "cursor": {"2"},
	}, srv.seen()[0])

	last, err := c.ListAddressesPage(context.Background(), ListAddressesOptions{Limit: 2, Cursor: page.NextCursor})
	require.NoError(t, err)
	assert.Equal(t, []string{"id-004"}, idsOf(last.Addresses))
	assert.Empty(t, last.NextCursor, "the last page names no next one")
}

// A page is always asked for by size. The request with no limit is the old
// one, which the server answers whole or refuses; a client that pages must
// never send it.
func TestListAddressesPage_AlwaysAsksForAPage(t *testing.T) {
	srv := newPagingServer(t, aliases(1), 10)

	_, err := srv.client(t).ListAddressesPage(context.Background(), ListAddressesOptions{})

	require.NoError(t, err)
	require.Len(t, srv.seen(), 1)
	assert.Equal(t, url.Values{"limit": {strconv.Itoa(addressPageLimit)}}, srv.seen()[0],
		"nothing but the page size: an unset filter is not sent")

	_, err = srv.client(t).ListAddressesPage(context.Background(), ListAddressesOptions{CatchAll: new(true)})
	require.NoError(t, err)
	assert.Equal(t, "true", srv.seen()[1].Get("catch_all"))
}

func TestListAddresses_ReadsEveryPage(t *testing.T) {
	for _, total := range []int{0, 1, 6, 7, 20} {
		t.Run(fmt.Sprintf("%d addresses in pages of 3", total), func(t *testing.T) {
			srv := newPagingServer(t, aliases(total), 3)

			got, err := srv.client(t).ListAddresses(context.Background(), "d1")

			require.NoError(t, err)
			assert.Equal(t, idsOf(aliases(total)), idsOf(got), "every address once, in the order the server gave them")
			for i, q := range srv.seen() {
				assert.Equal(t, "d1", q.Get("domain"), "request %d keeps the filter", i)
				assert.NotEmpty(t, q.Get("limit"), "request %d asks for a page", i)
			}
			assert.Len(t, srv.seen(), max(1, (total+2)/3))
		})
	}
}

func TestListAddresses_WithoutADomainSendsNoFilter(t *testing.T) {
	srv := newPagingServer(t, aliases(2), 10)

	got, err := srv.client(t).ListAddresses(context.Background(), "")

	require.NoError(t, err)
	require.Len(t, got, 2)
	require.NotNil(t, got[0].LocalPart)
	assert.Equal(t, "a000", *got[0].LocalPart)
	require.Len(t, srv.seen(), 1)
	assert.False(t, srv.seen()[0].Has("domain"), "an empty domain id must omit the query parameter")
}

// A server from before pages existed ignores limit and sends no header: one
// response, the whole list, and the client stops there.
func TestListAddresses_AServerWithoutPagesIsReadInOneRequest(t *testing.T) {
	srv := newPagingServer(t, aliases(9), 3)
	srv.answer = func(w http.ResponseWriter, _ *http.Request) bool {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(srv.addresses)
		return true
	}

	got, err := srv.client(t).ListAddresses(context.Background(), "")

	require.NoError(t, err)
	assert.Len(t, got, 9)
	assert.Len(t, srv.seen(), 1)
}

// The list is read until the server says it has ended, so a server that
// never says so must not keep the client reading for ever. One that hands
// back the cursor it was given, or a page with nothing on it and more to
// come, is not moving, and that is an error, not a reason to ask again.
func TestListAddresses_StopsWhenTheServerStopsMovingForward(t *testing.T) {
	tests := map[string]func(w http.ResponseWriter, r *http.Request) bool{
		"the same cursor again": func(w http.ResponseWriter, _ *http.Request) bool {
			w.Header().Set("Next-Cursor", "stuck")
			_, _ = w.Write([]byte(`[{"id":"id-000"}]`))
			return true
		},
		"an empty page that is not the last": func(w http.ResponseWriter, r *http.Request) bool {
			n, _ := strconv.Atoi(r.URL.Query().Get("cursor"))
			w.Header().Set("Next-Cursor", strconv.Itoa(n+1))
			_, _ = w.Write([]byte(`[]`))
			return true
		},
	}
	for name, answer := range tests {
		t.Run(name, func(t *testing.T) {
			srv := newPagingServer(t, nil, 3)
			srv.answer = func(w http.ResponseWriter, r *http.Request) bool {
				// The server gives up long after the client should have, so
				// that a client which never does fails this test instead of
				// hanging it.
				if len(srv.seen()) > 50 {
					_, _ = w.Write([]byte(`[]`))
					return true
				}
				return answer(w, r)
			}

			_, err := srv.client(t).ListAddresses(context.Background(), "")

			require.Error(t, err)
			var apiErr *Error
			require.True(t, errors.As(err, &apiErr), "%v", err)
			assert.Equal(t, CodeInternal, apiErr.Code, "the server's fault, so it reads as one")
			assert.LessOrEqual(t, len(srv.seen()), 3, "it did not keep asking")
		})
	}
}

func TestListAddresses_AFailedPageFailsTheListing(t *testing.T) {
	srv := newPagingServer(t, aliases(9), 3)
	srv.answer = func(w http.ResponseWriter, r *http.Request) bool {
		if r.URL.Query().Get("cursor") != "3" {
			return false
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = w.Write([]byte(`{"error":"internal","message":"internal error"}`))
		return true
	}

	got, err := srv.client(t).ListAddresses(context.Background(), "")

	require.Error(t, err)
	assert.Nil(t, got, "half a list is not returned as if it were the list")
}

func TestFindAddress(t *testing.T) {
	all := aliases(4)
	all = append(all, Address{ID: "id-all", DomainID: "d1", Domain: "example.com"})

	// filtered answers as the API does: only what the filters select.
	filtered := func(srv *pagingServer) {
		srv.answer = func(w http.ResponseWriter, r *http.Request) bool {
			q := r.URL.Query()
			out := []Address{}
			for _, a := range srv.addresses {
				switch {
				case q.Has("local_part") && (a.LocalPart == nil || *a.LocalPart != q.Get("local_part")):
				case q.Get("catch_all") == "true" && a.LocalPart != nil:
				default:
					out = append(out, a)
				}
			}
			_ = json.NewEncoder(w).Encode(out)
			return true
		}
	}
	// unfiltered is a server from before the filters: the whole domain.
	unfiltered := func(*pagingServer) {}

	for name, setup := range map[string]func(*pagingServer){"a server that filters": filtered, "a server that ignores the filters": unfiltered} {
		t.Run(name, func(t *testing.T) {
			srv := newPagingServer(t, all, 100)
			setup(srv)
			c := srv.client(t)
			ctx := context.Background()

			a, found, err := c.FindAddress(ctx, "d1", new("a002"))
			require.NoError(t, err)
			require.True(t, found)
			assert.Equal(t, "id-002", a.ID)

			a, found, err = c.FindAddress(ctx, "d1", new(" A003 "))
			require.NoError(t, err)
			require.True(t, found, "a local part is matched as the server stores one")
			assert.Equal(t, "id-003", a.ID)

			a, found, err = c.FindAddress(ctx, "d1", nil)
			require.NoError(t, err)
			require.True(t, found)
			assert.Equal(t, "id-all", a.ID, "nil is the catch-all")

			_, found, err = c.FindAddress(ctx, "d1", new("nobody"))
			require.NoError(t, err)
			assert.False(t, found, "never the first address that came back")
		})
	}

	t.Run("it asks for that address only", func(t *testing.T) {
		srv := newPagingServer(t, all, 100)
		filtered(srv)

		_, _, err := srv.client(t).FindAddress(context.Background(), "d1", new("A002"))
		require.NoError(t, err)
		_, _, err = srv.client(t).FindAddress(context.Background(), "d1", nil)
		require.NoError(t, err)

		seen := srv.seen()
		require.Len(t, seen, 2)
		assert.Equal(t, "d1", seen[0].Get("domain"))
		assert.Equal(t, "a002", seen[0].Get("local_part"))
		assert.False(t, seen[0].Has("catch_all"))
		assert.Equal(t, "d1", seen[1].Get("domain"))
		assert.Equal(t, "true", seen[1].Get("catch_all"))
		assert.False(t, seen[1].Has("local_part"))
	})

	t.Run("a catch-all is not found on a domain that has none", func(t *testing.T) {
		srv := newPagingServer(t, aliases(3), 100)

		_, found, err := srv.client(t).FindAddress(context.Background(), "d1", nil)

		require.NoError(t, err)
		assert.False(t, found)
	})
}
