package daemon

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"testing"

	"filippo.io/age"
	"github.com/mailvault/mailvault/internal/testpg"
	"github.com/mailvault/mailvault/pkg/mailvault"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// addressResponses is an http.RoundTripper that keeps the size and the
// query of every answer to GET /v1/addresses.
type addressResponses struct {
	mu   sync.Mutex
	seen []addressResponse
}

type addressResponse struct {
	query string
	bytes int
}

func (a *addressResponses) RoundTrip(r *http.Request) (*http.Response, error) {
	resp, err := http.DefaultTransport.RoundTrip(r)
	if err != nil || r.Method != http.MethodGet || r.URL.Path != "/v1/addresses" {
		return resp, err
	}
	body, err := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if err != nil {
		return nil, err
	}
	a.mu.Lock()
	a.seen = append(a.seen, addressResponse{query: r.URL.RawQuery, bytes: len(body)})
	a.mu.Unlock()
	resp.Body = io.NopCloser(strings.NewReader(string(body)))
	return resp, nil
}

// take returns what was seen since the last call.
func (a *addressResponses) take() []addressResponse {
	a.mu.Lock()
	defer a.mu.Unlock()
	out := a.seen
	a.seen = nil
	return out
}

// TestEndToEnd_AnAccountOfFiveThousandAliasesIsListedWholeAndSearchedByName
// is the account that could not be listed: five thousand aliases came to
// 1.6 MB in the single response the API gave, and the client accepts 1 MiB.
// Naming one alias failed the same way, because finding it meant listing
// its domain.
//
// The aliases are written by one statement, so all five thousand share a
// creation time, to the microsecond. That is the case a page boundary has
// to survive, and only a real database orders it.
func TestEndToEnd_AnAccountOfFiveThousandAliasesIsListedWholeAndSearchedByName(t *testing.T) {
	if testing.Short() {
		t.Skip("requires docker")
	}
	const aliases = 5000
	// What the client accepts in one response: maxResponseBytes in pkg/mailvault.
	const clientResponseCap = 1 << 20

	pool, dsn := testpg.Start(t)
	cfg := webhookE2EConfig(dsn)
	cfg.Role = roleAPI
	cfg.InternalToken = testInternalToken
	d, logs := startDaemon(t, cfg)
	base := "http://" + d.httpLn.Addr().String()
	ctx := t.Context()

	anon, err := mailvault.New(base)
	require.NoError(t, err)
	_, key, err := anon.Register(ctx, "owner@example.test", "")
	require.NoError(t, err)
	responses := &addressResponses{}
	c, err := mailvault.New(base, mailvault.WithAPIKey(key), mailvault.WithHTTPClient(&http.Client{Transport: responses}))
	require.NoError(t, err)

	big, err := c.AddDomain(ctx, "big.example.test")
	require.NoError(t, err)
	small, err := c.AddDomain(ctx, "small.example.test")
	require.NoError(t, err)

	tag, err := pool.Exec(ctx,
		`INSERT INTO addresses (domain_id, local_part, destinations)
		 SELECT $1, 'a' || lpad(g::text, 5, '0'), ARRAY['someone@elsewhere.test']
		 FROM generate_series(0, $2::int - 1) g`, big.ID, aliases)
	require.NoError(t, err)
	require.EqualValues(t, aliases, tag.RowsAffected())
	var instants int
	require.NoError(t, pool.QueryRow(ctx, `SELECT count(DISTINCT created_at) FROM addresses WHERE domain_id = $1`, big.ID).Scan(&instants))
	require.Equal(t, 1, instants, "the aliases must share a creation time, or this is not the case under test")

	identity, err := age.GenerateX25519Identity()
	require.NoError(t, err)
	box, err := c.AddInbox(ctx, "everything", identity.Recipient().String())
	require.NoError(t, err)
	catchAll, err := c.AddAddress(ctx, big.ID, nil, nil, nil, box.ID)
	require.NoError(t, err)
	for _, name := range []string{"hi", "a04321"} { // a04321 exists on both domains
		_, err := c.AddAddress(ctx, small.ID, new(name), []string{"someone@elsewhere.test"}, nil, "")
		require.NoError(t, err)
	}
	responses.take()

	t.Run("the whole account is listed, every address once", func(t *testing.T) {
		all, err := c.ListAddresses(ctx, "")
		require.NoError(t, err)

		require.Len(t, all, aliases+3)
		seen := map[string]bool{}
		names := map[string]int{}
		for i, a := range all {
			require.False(t, seen[a.ID], "address %s is listed twice", a.ID)
			seen[a.ID] = true
			if a.DomainID == big.ID && a.LocalPart != nil {
				names[*a.LocalPart]++
			}
			if i > 0 {
				require.False(t, a.CreatedAt.Before(all[i-1].CreatedAt), "position %d: oldest first", i)
			}
		}
		require.Len(t, names, aliases, "no alias is missing")
		for i := range aliases {
			require.Equal(t, 1, names[fmt.Sprintf("a%05d", i)], "alias %d", i)
		}

		got := responses.take()
		require.Greater(t, len(got), 1, "it took more than one response")
		for _, r := range got {
			assert.LessOrEqual(t, r.bytes, clientResponseCap, r.query)
		}
	})

	t.Run("one domain is listed whole", func(t *testing.T) {
		ofBig, err := c.ListAddresses(ctx, big.ID)
		require.NoError(t, err)
		assert.Len(t, ofBig, aliases+1)

		ofSmall, err := c.ListAddresses(ctx, small.ID)
		require.NoError(t, err)
		assert.Len(t, ofSmall, 2)
		responses.take()
	})

	t.Run("pages of any size join into the same list", func(t *testing.T) {
		whole, err := c.ListAddresses(ctx, big.ID)
		require.NoError(t, err)
		var joined []string
		o := mailvault.ListAddressesOptions{DomainID: big.ID, Limit: 777}
		for {
			page, err := c.ListAddressesPage(ctx, o)
			require.NoError(t, err)
			for _, a := range page.Addresses {
				joined = append(joined, a.ID)
			}
			if page.NextCursor == "" {
				break
			}
			require.Len(t, page.Addresses, 777, "a page that is not the last is full")
			o.Cursor = page.NextCursor
		}
		want := make([]string, len(whole))
		for i, a := range whole {
			want[i] = a.ID
		}
		assert.Equal(t, want, joined, "the same addresses in the same order")
		responses.take()
	})

	t.Run("one address is found by name without listing its domain", func(t *testing.T) {
		for _, name := range []string{"a00000", "a04321", "A04999"} {
			a, found, err := c.FindAddress(ctx, big.ID, new(name))
			require.NoError(t, err)
			require.True(t, found, name)
			require.NotNil(t, a.LocalPart)
			assert.Equal(t, strings.ToLower(name), *a.LocalPart)
			assert.Equal(t, big.ID, a.DomainID, "the alias of this domain, not its namesake on another")
		}

		a, found, err := c.FindAddress(ctx, big.ID, nil)
		require.NoError(t, err)
		require.True(t, found)
		assert.Equal(t, catchAll.ID, a.ID)

		_, found, err = c.FindAddress(ctx, big.ID, new("nobody"))
		require.NoError(t, err)
		assert.False(t, found)
		_, found, err = c.FindAddress(ctx, small.ID, nil)
		require.NoError(t, err)
		assert.False(t, found, "the other domain's catch-all is not this one's")

		got := responses.take()
		require.Len(t, got, 6, "one request an address")
		for _, r := range got {
			assert.Less(t, r.bytes, 1024, "one address at most, not a domain: %s", r.query)
		}
	})

	t.Run("the request with no limit is answered whole or refused", func(t *testing.T) {
		get := func(query string) (int, []byte) {
			req, err := http.NewRequestWithContext(ctx, http.MethodGet, base+"/v1/addresses"+query, nil)
			require.NoError(t, err)
			req.Header.Set("Authorization", "Bearer "+key)
			resp, err := http.DefaultClient.Do(req)
			require.NoError(t, err)
			defer func() { _ = resp.Body.Close() }()
			body, err := io.ReadAll(resp.Body)
			require.NoError(t, err)
			return resp.StatusCode, body
		}

		status, body := get("?domain=" + small.ID)
		require.Equal(t, http.StatusOK, status, "%s", body)
		var list []json.RawMessage
		require.NoError(t, json.Unmarshal(body, &list))
		assert.Len(t, list, 2, "a list that fits is the array it always was")

		for _, query := range []string{"", "?domain=" + big.ID} {
			status, body := get(query)
			require.Equal(t, http.StatusBadRequest, status, "%s", body)
			var e struct{ Error, Message string }
			require.NoError(t, json.Unmarshal(body, &e))
			assert.Equal(t, "validation", e.Error)
			assert.Contains(t, e.Message, "limit")
			assert.Less(t, len(body), 1024, "refused, not sent and then cut")
		}
	})

	assert.NotContains(t, logs(), "unhandled error", "nothing here is the server's failure")
}
