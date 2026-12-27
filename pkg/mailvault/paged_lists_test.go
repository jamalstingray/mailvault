package mailvault

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"sync/atomic"
	"testing"

	"github.com/mailvault/mailvault/internal/apitest"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// An account with more endpoints than one page holds is listed whole against
// the real API: every endpoint once, oldest first.
func TestListEndpoints_ReadsEveryPageOfALargeAccount(t *testing.T) {
	const total = 2500
	ctx := context.Background()
	c, store := apiClient(t)
	store.SeedEndpoints("owner@example.com", total)

	got, err := c.ListEndpoints(ctx)

	require.NoError(t, err)
	require.Len(t, got, total)
	seen := map[string]bool{}
	for i, e := range got {
		require.Equal(t, fmt.Sprintf("s%05d", i), e.Name, "position %d: in the order created", i)
		require.False(t, seen[e.ID], "endpoint %s is listed twice", e.ID)
		seen[e.ID] = true
	}

	// One page of it, by size, with the place the next one starts.
	page, err := c.ListEndpointsPage(ctx, ListEndpointsOptions{Limit: 3})
	require.NoError(t, err)
	require.Len(t, page.Endpoints, 3)
	require.NotEmpty(t, page.NextCursor)
	next, err := c.ListEndpointsPage(ctx, ListEndpointsOptions{Limit: 3, Cursor: page.NextCursor})
	require.NoError(t, err)
	require.Len(t, next.Endpoints, 3)
	assert.Equal(t, "s00003", next.Endpoints[0].Name)
}

// One endpoint is asked for by name, however many the account has.
func TestFindEndpoint_AsksForTheOneEndpointNamed(t *testing.T) {
	ctx := context.Background()
	c, store := apiClient(t)
	store.SeedEndpoints("owner@example.com", 2500)

	e, found, err := c.FindEndpoint(ctx, "s02345")
	require.NoError(t, err)
	require.True(t, found)
	assert.Equal(t, "s02345", e.Name)

	for _, absent := range []string{"nobody", "S02345", ""} {
		_, found, err = c.FindEndpoint(ctx, absent)
		require.NoError(t, err, "name %q", absent)
		assert.False(t, found, "name %q", absent)
	}
}

// What FindEndpoint returns is about to be edited or deleted, so it is the
// endpoint named or nothing: an answer that holds some other endpoint, from
// a server that ignored the filter, is not taken for it.
func TestFindEndpoint_DoesNotTakeAnotherEndpointForTheOneNamed(t *testing.T) {
	var gotName, gotLimit string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotName, gotLimit = r.URL.Query().Get("name"), r.URL.Query().Get("limit")
		_, _ = w.Write([]byte(`[{"id":"e1","name":"staging"},{"id":"e2","name":"prod"}]`))
	}))
	defer srv.Close()
	c, err := New(srv.URL, WithAPIKey("k"), WithHTTPClient(srv.Client()))
	require.NoError(t, err)

	e, found, err := c.FindEndpoint(context.Background(), "prod")
	require.NoError(t, err)
	require.True(t, found)
	assert.Equal(t, "e2", e.ID)
	assert.Equal(t, "prod", gotName)
	assert.NotEmpty(t, gotLimit, "a page is always asked for by size")

	_, found, err = c.FindEndpoint(context.Background(), "Prod")
	require.NoError(t, err)
	assert.False(t, found, "a name is compared as written")
}

// An account with more keys than one page holds is listed whole against the
// real API: every key once, oldest first, the one it registered with first.
func TestListKeys_ReadsEveryPageOfALargeAccount(t *testing.T) {
	const total = 2500
	ctx := context.Background()
	c, store := apiClient(t)
	store.SeedKeys("owner@example.com", total)

	got, err := c.ListKeys(ctx)

	require.NoError(t, err)
	require.Len(t, got, total+1)
	seen := map[string]bool{}
	for i, k := range got[1:] {
		require.Equal(t, fmt.Sprintf("s%05d", i), k.Name, "position %d: in the order created", i+1)
		require.False(t, seen[k.ID], "key %s is listed twice", k.ID)
		seen[k.ID] = true
		require.Empty(t, k.Key, "a listing never carries plaintext")
	}

	page, err := c.ListKeysPage(ctx, ListKeysOptions{Limit: 3})
	require.NoError(t, err)
	require.Len(t, page.Keys, 3)
	require.NotEmpty(t, page.NextCursor)
	next, err := c.ListKeysPage(ctx, ListKeysOptions{Limit: 3, Cursor: page.NextCursor})
	require.NoError(t, err)
	require.Len(t, next.Keys, 3)
	assert.Equal(t, "s00002", next.Keys[0].Name)
}

// brokenListing is a server whose listings follow script: the answer to
// request n is the Next-Cursor script gives it and one item with the id it
// gives. After the last request it expects, it answers 500, so that a
// client that never stops reading fails the test instead of hanging it.
func brokenListing(t *testing.T, patience int, script func(n int) (next, id string)) (c *Client, requests func() int) {
	t.Helper()
	var n atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		i := int(n.Add(1))
		if i > patience {
			http.Error(w, `{"error":"internal","message":"the client never stopped reading"}`, http.StatusInternalServerError)
			return
		}
		next, id := script(i)
		if next != "" {
			w.Header().Set("Next-Cursor", next)
		}
		_, _ = fmt.Fprintf(w, `[{"id":%q,"name":"n","domain":"d.test"}]`, id)
	}))
	t.Cleanup(srv.Close)
	c, err := New(srv.URL, WithAPIKey("k"), WithHTTPClient(srv.Client()))
	require.NoError(t, err)
	return c, func() int { return int(n.Load()) }
}

// everyListing is each of the four listings that read every page.
func everyListing(c *Client) map[string]func(context.Context) (int, error) {
	return map[string]func(context.Context) (int, error){
		"domains":   func(ctx context.Context) (int, error) { l, err := c.ListDomains(ctx); return len(l), err },
		"addresses": func(ctx context.Context) (int, error) { l, err := c.ListAddresses(ctx, ""); return len(l), err },
		"endpoints": func(ctx context.Context) (int, error) { l, err := c.ListEndpoints(ctx); return len(l), err },
		"keys":      func(ctx context.Context) (int, error) { l, err := c.ListKeys(ctx); return len(l), err },
	}
}

// A server that says there is another page and never moves on to it would
// keep this client reading for ever, whichever listing it is. The reading
// stops, with an error that names the listing.
func TestEveryListing_StopsWhenItDoesNotAdvance(t *testing.T) {
	for what := range everyListing(nil) {
		t.Run(what, func(t *testing.T) {
			c, requests := brokenListing(t, 20, func(n int) (string, string) {
				return "same", fmt.Sprintf("x%d", n)
			})

			n, err := everyListing(c)[what](context.Background())

			var apiErr *Error
			require.ErrorAs(t, err, &apiErr)
			assert.Equal(t, CodeInternal, apiErr.Code)
			assert.Contains(t, apiErr.Message, "listing of "+what+" does not advance")
			assert.Zero(t, n, "the whole list or an error, never part of it")
			assert.Equal(t, 2, requests(), "the page that led back to itself was the last one read")
		})
	}
}

// The cursor need not come back at once. A listing that goes round a ring
// of two cursors, or of seven, is read once round and no further: looking
// only at the page before, the reading of a ring never ended.
func TestEveryListing_StopsWhenItsCursorsGoRoundInARing(t *testing.T) {
	for _, ring := range []int{2, 3, 7} {
		for what := range everyListing(nil) {
			t.Run(fmt.Sprintf("%d/%s", ring, what), func(t *testing.T) {
				// Every page brings an item never seen, so nothing but
				// the cursors says the reading is going nowhere.
				c, requests := brokenListing(t, 10*ring, func(n int) (string, string) {
					return fmt.Sprintf("cursor-%d", n%ring), fmt.Sprintf("x%d", n)
				})

				n, err := everyListing(c)[what](context.Background())

				var apiErr *Error
				require.ErrorAs(t, err, &apiErr)
				assert.Equal(t, CodeInternal, apiErr.Code)
				assert.Contains(t, apiErr.Message, "listing of "+what+" does not advance")
				assert.Zero(t, n)
				assert.Equal(t, ring+1, requests(), "once round the ring, and the page that closed it")
			})
		}
	}
}

// A server can also hand out a cursor it never gave before with items it
// already gave: no cursor repeats, and the list would grow for as long as
// the server went on. An item listed twice ends the reading.
func TestEveryListing_StopsWhenAPageBringsWhatWasAlreadyListed(t *testing.T) {
	for what := range everyListing(nil) {
		t.Run(what, func(t *testing.T) {
			c, requests := brokenListing(t, 50, func(n int) (string, string) {
				return fmt.Sprintf("fresh-%d", n), fmt.Sprintf("x%d", n%4)
			})

			n, err := everyListing(c)[what](context.Background())

			var apiErr *Error
			require.ErrorAs(t, err, &apiErr)
			assert.Contains(t, apiErr.Message, "listing of "+what+" does not advance")
			assert.Zero(t, n)
			assert.Equal(t, 5, requests(), "four different items, and the page that repeated the first")
		})
	}
}

// A page that is not the last and brings nothing would also never end.
func TestEveryPage_StopsOnAnEmptyPageThatIsNotTheLast(t *testing.T) {
	calls := 0
	_, err := everyPage(context.Background(), "things", strconv.Itoa, func(string) ([]int, string, error) {
		calls++
		return nil, fmt.Sprintf("cursor-%d", calls), nil
	})

	var apiErr *Error
	require.ErrorAs(t, err, &apiErr)
	assert.Equal(t, 1, calls)
}

// A listing is given up when the caller's context ends, between two pages
// as much as inside one, and the caller can tell that is what happened.
func TestEveryPage_StopsWhenTheContextEnds(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	calls := 0
	got, err := everyPage(ctx, "things", strconv.Itoa, func(string) ([]int, string, error) {
		calls++
		if calls == 3 {
			cancel() // while the third page is being read
		}
		return []int{calls}, fmt.Sprintf("cursor-%d", calls), nil
	})

	require.ErrorIs(t, err, context.Canceled)
	assert.Nil(t, got)
	assert.Equal(t, 3, calls, "no page is asked for after the context ended")
}

// The same through a listing, with a deadline: a server that would go on
// giving pages for ever is read until the caller's time is up.
func TestEveryListing_StopsAtTheCallersDeadline(t *testing.T) {
	for what := range everyListing(nil) {
		t.Run(what, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			c, requests := brokenListing(t, 1000, func(n int) (string, string) {
				if n == 3 {
					cancel()
				}
				return fmt.Sprintf("cursor-%d", n), fmt.Sprintf("x%d", n)
			})

			n, err := everyListing(c)[what](ctx)

			require.ErrorIs(t, err, context.Canceled)
			assert.Zero(t, n)
			assert.LessOrEqual(t, requests(), 4)
		})
	}
}

// A page that fails in the middle fails the listing: the pages already
// read are not handed back as if they were the list.
func TestEveryListing_FailsWholeWhenAPageInTheMiddleFails(t *testing.T) {
	for what := range everyListing(nil) {
		t.Run(what, func(t *testing.T) {
			// Two good pages, then the server's patience ends in a 500.
			c, requests := brokenListing(t, 2, func(n int) (string, string) {
				return fmt.Sprintf("cursor-%d", n), fmt.Sprintf("x%d", n)
			})

			n, err := everyListing(c)[what](context.Background())

			var apiErr *Error
			require.ErrorAs(t, err, &apiErr)
			assert.Equal(t, http.StatusInternalServerError, apiErr.StatusCode)
			assert.Zero(t, n)
			assert.Equal(t, 3, requests())
		})
	}
}

// What the checks must not get in the way of: a long listing, read whole
// and in order, whose pages are full to the last.
func TestEveryPage_ReadsALongListingWhoseLastPageIsFull(t *testing.T) {
	const total, size = 10000, 1000
	calls := 0
	got, err := everyPage(context.Background(), "things", strconv.Itoa, func(cursor string) ([]int, string, error) {
		calls++
		start := 0
		if cursor != "" {
			var err error
			start, err = strconv.Atoi(cursor)
			require.NoError(t, err)
		}
		items := make([]int, size)
		for i := range items {
			items[i] = start + i
		}
		if start+size == total {
			return items, "", nil // full, and the last
		}
		return items, strconv.Itoa(start + size), nil
	})

	require.NoError(t, err)
	require.Len(t, got, total)
	for i, v := range got {
		require.Equal(t, i, v)
	}
	assert.Equal(t, total/size, calls, "a full last page is not followed by a request for an empty one")
}

// Against the real API: an account whose domains fill their pages exactly
// is listed in that many requests, and one with nothing is an empty list.
func TestListings_OfExactlyFullPagesAndOfNothing(t *testing.T) {
	ctx := context.Background()
	srv, store := apitest.New(apitest.Config{})
	t.Cleanup(srv.Close)
	var requests atomic.Int32
	counting := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		if r.URL.Path == "/v1/domains" {
			requests.Add(1)
		}
		return srv.Client().Transport.RoundTrip(r)
	})}
	anon, err := New(srv.URL, WithHTTPClient(counting))
	require.NoError(t, err)
	_, key, err := anon.Register(ctx, "owner@example.com", "")
	require.NoError(t, err)
	c, err := New(srv.URL, WithAPIKey(key), WithHTTPClient(counting))
	require.NoError(t, err)

	for what, list := range everyListing(c) {
		n, err := list(ctx)
		require.NoError(t, err, what)
		if what == "keys" {
			assert.Equal(t, 1, n, "the key the account registered with")
			continue
		}
		assert.Zero(t, n, what)
	}

	store.SeedDomains("owner@example.com", 2*pageLimit)
	requests.Store(0)
	domains, err := c.ListDomains(ctx)
	require.NoError(t, err)
	assert.Len(t, domains, 2*pageLimit)
	assert.EqualValues(t, 2, requests.Load(), "two full pages, and no third request for an empty one")
}

// roundTripFunc is an http.RoundTripper made of a function.
type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }
