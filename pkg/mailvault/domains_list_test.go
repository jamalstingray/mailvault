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

// An account with far more domains than one response carries is listed
// whole against the real API: every domain once, oldest first. With one
// response for the whole list, four thousand domains were already more than
// this client would read.
func TestListDomains_ReadsEveryPageOfALargeAccount(t *testing.T) {
	const total = 10000
	ctx := context.Background()
	c, store := apiClient(t)
	store.SeedDomains("owner@example.com", total)

	got, err := c.ListDomains(ctx)

	require.NoError(t, err)
	require.Len(t, got, total)
	seen := map[string]bool{}
	for i, d := range got {
		require.Equal(t, fmt.Sprintf("s%05d.example", i), d.Domain, "position %d: in the order claimed", i)
		require.False(t, seen[d.ID], "domain %s is listed twice", d.ID)
		seen[d.ID] = true
	}

	// One page of it, by size, with the place the next one starts.
	page, err := c.ListDomainsPage(ctx, ListDomainsOptions{Limit: 3})
	require.NoError(t, err)
	require.Len(t, page.Domains, 3)
	require.NotEmpty(t, page.NextCursor)
	next, err := c.ListDomainsPage(ctx, ListDomainsOptions{Limit: 3, Cursor: page.NextCursor})
	require.NoError(t, err)
	require.Len(t, next.Domains, 3)
	assert.Equal(t, "s00003.example", next.Domains[0].Domain)
}

// One domain is asked for by name, however many the account has and however
// the name was typed.
func TestFindDomain_AsksForTheOneDomainNamed(t *testing.T) {
	ctx := context.Background()
	c, store := apiClient(t)
	store.SeedDomains("owner@example.com", 5000)

	d, found, err := c.FindDomain(ctx, " S04321.Example. ")
	require.NoError(t, err)
	require.True(t, found)
	assert.Equal(t, "s04321.example", d.Domain)

	_, found, err = c.FindDomain(ctx, "nobody.example")
	require.NoError(t, err)
	assert.False(t, found)
}

// What FindDomain returns is about to be verified or removed, so it is the
// domain named or nothing: an answer that holds some other domain, from a
// server that ignored the filter, is not taken for it.
func TestFindDomain_DoesNotTakeAnotherDomainForTheOneNamed(t *testing.T) {
	var gotName, gotLimit string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotName, gotLimit = r.URL.Query().Get("name"), r.URL.Query().Get("limit")
		_, _ = w.Write([]byte(`[{"id":"d1","domain":"other.test"},{"id":"d2","domain":"example.com"}]`))
	}))
	defer srv.Close()
	c, err := New(srv.URL, WithAPIKey("k"), WithHTTPClient(srv.Client()))
	require.NoError(t, err)

	d, found, err := c.FindDomain(context.Background(), "Example.COM")
	require.NoError(t, err)
	require.True(t, found)
	assert.Equal(t, "d2", d.ID)
	assert.Equal(t, "example.com", gotName, "the name is sent as the server stores one")
	assert.NotEmpty(t, gotLimit, "a page is always asked for by size")

	_, found, err = c.FindDomain(context.Background(), "third.test")
	require.NoError(t, err)
	assert.False(t, found)
}

// A server that says there is another page and never moves on to it would
// keep this client reading for ever. The reading stops, with an error.
func TestListDomains_StopsWhenTheListingDoesNotAdvance(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Next-Cursor", "same")
		_, _ = w.Write([]byte(`[{"id":"d1","domain":"example.com"}]`))
	}))
	defer srv.Close()
	c, err := New(srv.URL, WithAPIKey("k"), WithHTTPClient(srv.Client()))
	require.NoError(t, err)

	_, err = c.ListDomains(context.Background())

	var apiErr *Error
	require.ErrorAs(t, err, &apiErr)
	assert.Contains(t, apiErr.Message, "does not advance")
}
