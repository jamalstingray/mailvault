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

// A domain has one id, however its name is written: in Unicode or as the
// Punycode the server stores, in capitals, with a root dot, with spaces
// around it, or with a letter made of two code points.
func TestFindDomain_FindsOneDomainUnderEverySpellingOfItsName(t *testing.T) {
	ctx := context.Background()
	c, _ := apiClient(t)
	added, err := c.AddDomain(ctx, "bücher.test")
	require.NoError(t, err)
	require.Equal(t, "xn--bcher-kva.test", added.Domain, "stored as Punycode")

	for _, name := range []string{
		"bücher.test",
		"BÜCHER.TEST",
		"Bücher.Test.",
		"  bücher.test\t",
		"bu\u0308cher.test", // u and a combining diaeresis
		"xn--bcher-kva.test",
		"XN--BCHER-KVA.TEST.",
	} {
		t.Run(name, func(t *testing.T) {
			d, found, err := c.FindDomain(ctx, name)
			require.NoError(t, err)
			require.True(t, found)
			assert.Equal(t, added.ID, d.ID)
		})
	}
}

// Names that look alike are other domains: each is found under its own
// spellings only.
func TestFindDomain_KeepsNamesThatLookAlikeApart(t *testing.T) {
	ctx := context.Background()
	c, _ := apiClient(t)
	umlaut, err := c.AddDomain(ctx, "bücher.test")
	require.NoError(t, err)
	plain, err := c.AddDomain(ctx, "bucher.test")
	require.NoError(t, err)
	require.NotEqual(t, umlaut.ID, plain.ID)

	d, found, err := c.FindDomain(ctx, "BUCHER.test")
	require.NoError(t, err)
	require.True(t, found)
	assert.Equal(t, plain.ID, d.ID)

	for _, name := range []string{
		"buecher.test",        // the transliteration
		"bücher.example",      // another parent
		"www.bücher.test",     // a subdomain
		"xn--bcher-kva.tes",   // one letter short
		"bücher.test.invalid", // the name as a prefix
		"straße.test",         // not "strasse.test", and neither is claimed
	} {
		t.Run(name, func(t *testing.T) {
			_, found, err := c.FindDomain(ctx, name)
			require.NoError(t, err)
			assert.False(t, found)
		})
	}
}

// A name no domain could have is refused as AddDomain refuses it: it is not
// "not found", and it never becomes a listing with no filter.
func TestFindDomain_RefusesANameNoDomainCouldHave(t *testing.T) {
	c, _ := apiClient(t)
	_, err := c.AddDomain(context.Background(), "example.com")
	require.NoError(t, err)

	for _, name := range []string{"", "  ", ".", "example..com", "exa mple.com", "example.com\u3002", "bücher\x00.test"} {
		t.Run(name, func(t *testing.T) {
			_, found, err := c.FindDomain(context.Background(), name)
			var apiErr *Error
			require.ErrorAs(t, err, &apiErr)
			assert.Equal(t, CodeValidation, apiErr.Code)
			assert.False(t, found)
		})
	}
}

// replayedAnswer is a server, or a cache in front of one, that gives every
// lookup the answer to one of them: normalized in the Normalized-Name
// header, when it is not empty, and one domain called stored.
func replayedAnswer(t *testing.T, normalized, stored string) (c *Client, sentName func() string) {
	t.Helper()
	var got string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = r.URL.Query().Get("name")
		if normalized != "" {
			w.Header().Set("Normalized-Name", normalized)
		}
		_, _ = fmt.Fprintf(w, `[{"id":"d1","domain":%q}]`, stored)
	}))
	t.Cleanup(srv.Close)
	c, err := New(srv.URL, WithAPIKey("k"), WithHTTPClient(srv.Client()))
	require.NoError(t, err)
	return c, func() string { return got }
}

// A name outside ASCII is sent as it was written, and the answer is taken
// when the domain in it is the one the server says it looked for.
func TestFindDomain_TakesTheServersWordForHowAnInternationalNameIsStored(t *testing.T) {
	c, sentName := replayedAnswer(t, "xn--bcher-kva.test", "xn--bcher-kva.test")

	d, found, err := c.FindDomain(context.Background(), " Bücher.test ")

	require.NoError(t, err)
	require.True(t, found)
	assert.Equal(t, "d1", d.ID)
	assert.Equal(t, "Bücher.test", sentName(), "the server is the one that writes it as stored")
}

// The answer to another lookup is not taken for this one. For a name in
// ASCII the client needs nobody's word: it knows how that name is stored.
func TestFindDomain_DoesNotTakeAnotherLookupsAnswerForAnASCIIName(t *testing.T) {
	c, _ := replayedAnswer(t, "xn--bcher-kva.test", "xn--bcher-kva.test")

	for _, name := range []string{"bucher.test", "xn--bcher.test", "example.com"} {
		_, found, err := c.FindDomain(context.Background(), name)
		require.NoError(t, err)
		assert.False(t, found, name)
	}
}

// An international name whose answer does not hold the domain the server
// says it looked for is not found.
func TestFindDomain_DoesNotTakeADomainTheServerDidNotLookFor(t *testing.T) {
	c, _ := replayedAnswer(t, "xn--bcher-kva.test", "other.test")

	_, found, err := c.FindDomain(context.Background(), "bücher.test")

	require.NoError(t, err)
	assert.False(t, found)
}

// A server that does not say how it stores an international name gave an
// answer nothing can be checked against. That is an error: "not found"
// would be a guess, and so would taking the domain.
func TestFindDomain_FailsWhenAnInternationalNamesAnswerCannotBeChecked(t *testing.T) {
	c, _ := replayedAnswer(t, "", "xn--bcher-kva.test")

	_, found, err := c.FindDomain(context.Background(), "bücher.test")

	var apiErr *Error
	require.ErrorAs(t, err, &apiErr)
	assert.Equal(t, CodeInternal, apiErr.Code)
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
