package mailvault

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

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

// A server that says there is another page and never moves on to it would
// keep this client reading for ever, whichever listing it is. The reading
// stops, with an error that names the listing.
func TestEveryListing_StopsWhenItDoesNotAdvance(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Next-Cursor", "same")
		_, _ = w.Write([]byte(`[{"id":"x1","name":"one"}]`))
	}))
	defer srv.Close()
	c, err := New(srv.URL, WithAPIKey("k"), WithHTTPClient(srv.Client()))
	require.NoError(t, err)
	ctx := context.Background()

	listings := map[string]func() error{
		"endpoints": func() error { _, err := c.ListEndpoints(ctx); return err },
		"keys":      func() error { _, err := c.ListKeys(ctx); return err },
	}
	for what, list := range listings {
		t.Run(what, func(t *testing.T) {
			var apiErr *Error
			require.ErrorAs(t, list(), &apiErr)
			assert.Contains(t, apiErr.Message, "listing of "+what+" does not advance")
		})
	}
}

// A page that is not the last and brings nothing would also never end.
func TestEveryPage_StopsOnAnEmptyPageThatIsNotTheLast(t *testing.T) {
	calls := 0
	_, err := everyPage("things", func(string) ([]int, string, error) {
		calls++
		return nil, fmt.Sprintf("cursor-%d", calls), nil
	})

	var apiErr *Error
	require.ErrorAs(t, err, &apiErr)
	assert.Equal(t, 1, calls)
}
