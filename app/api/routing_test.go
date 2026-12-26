package api

import (
	"fmt"
	"net/http"
	"testing"
	"time"

	"github.com/mailvault/mailvault/domain/routing"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestDomains_CreateReturnsDNSInstructions(t *testing.T) {
	ts := newTestServer(t, Config{})
	key := ts.registerUser(t, "a@b.test")

	status, body := ts.do(t, http.MethodPost, "/v1/domains", key, map[string]any{"domain": "Example.com"})

	require.Equal(t, http.StatusCreated, status)
	assert.Equal(t, "example.com", body["domain"])
	assert.Equal(t, routing.StatusPending, body["status"])
	assert.Nil(t, body["verified_at"])

	dns, ok := body["dns"].(map[string]any)
	require.True(t, ok, "dns missing: %v", body)
	assert.Equal(t, "_mailvault.example.com", dns["txt_name"])
	assert.Equal(t, "mailvault-verify=tok0123456789", dns["txt_value"])

	// The list and get views render the same shape.
	id := body["id"].(string)
	status, got := ts.do(t, http.MethodGet, "/v1/domains/"+id, key, nil)
	require.Equal(t, http.StatusOK, status)
	assert.Equal(t, body["dns"], got["dns"])

	status, all := ts.doList(t, http.MethodGet, "/v1/domains", key, nil)
	require.Equal(t, http.StatusOK, status)
	require.Len(t, all, 1)
	assert.Equal(t, "example.com", all[0]["domain"])
}

func TestDomains_VerifyMapsErrors(t *testing.T) {
	ts := newTestServer(t, Config{})
	key := ts.registerUser(t, "a@b.test")
	id := ts.addDomain(t, key, "example.com")

	status, body := ts.do(t, http.MethodPost, "/v1/domains/"+id+"/verify", key, nil)
	require.Equal(t, http.StatusOK, status)
	assert.Equal(t, routing.StatusVerified, body["status"])
	assert.NotNil(t, body["verified_at"])

	for _, tc := range []struct {
		name   string
		err    error
		status int
		code   string
	}{
		{"verification failed", routing.ErrVerificationFailed, http.StatusUnprocessableEntity, "verification_failed"},
		{"dns unavailable", fmt.Errorf("%w: dns lookup failed", routing.ErrDNSUnavailable), http.StatusServiceUnavailable, "dns_unavailable"},
		{"unknown domain", routing.ErrNotFound, http.StatusNotFound, "not_found"},
		{"already verified elsewhere", routing.ErrDomainTaken, http.StatusConflict, "conflict"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ts.routing.setVerifyErr(tc.err)
			t.Cleanup(func() { ts.routing.setVerifyErr(nil) })

			status, body := ts.do(t, http.MethodPost, "/v1/domains/"+id+"/verify", key, nil)
			assert.Equal(t, tc.status, status)
			assert.Equal(t, tc.code, body["error"])
			assert.NotEmpty(t, body["message"])
		})
	}
}

// TestDomains_VerifyConflictSaysAnotherAccountHoldsIt pins the one place
// routing.ErrDomainTaken means something other than "you already added this":
// on the verify route it is another account's verified claim, and the generic
// "domain is already registered" would send the caller looking for a
// duplicate of their own that does not exist.
func TestDomains_VerifyConflictSaysAnotherAccountHoldsIt(t *testing.T) {
	ts := newTestServer(t, Config{})
	key := ts.registerUser(t, "a@b.test")
	id := ts.addDomain(t, key, "example.com")

	ts.routing.setVerifyErr(routing.ErrDomainTaken)
	t.Cleanup(func() { ts.routing.setVerifyErr(nil) })

	status, body := ts.do(t, http.MethodPost, "/v1/domains/"+id+"/verify", key, nil)
	require.Equal(t, http.StatusConflict, status)
	assert.Equal(t, "conflict", body["error"])
	assert.Equal(t, "another account has already verified this domain", body["message"])
}

func TestAddresses_CreateValidationMapping(t *testing.T) {
	ts := newTestServer(t, Config{})
	key := ts.registerUser(t, "a@b.test")
	domainID := ts.addDomain(t, key, "example.com")

	payload := map[string]any{
		"domain_id":    domainID,
		"local_part":   "hello",
		"destinations": []string{"me@dest.test"},
	}

	status, created := ts.do(t, http.MethodPost, "/v1/addresses", key, payload)
	require.Equal(t, http.StatusCreated, status)
	assert.Equal(t, "hello", created["local_part"])
	assert.Equal(t, domainID, created["domain_id"])
	assert.Equal(t, "example.com", created["domain"])
	assert.Equal(t, []any{"me@dest.test"}, created["destinations"])
	assert.Equal(t, []any{}, created["endpoint_ids"], "no endpoint_ids in the request renders as [], not null")
	assert.Equal(t, true, created["enabled"])

	// A catch-all renders local_part as null.
	status, catchAll := ts.do(t, http.MethodPost, "/v1/addresses", key, map[string]any{
		"domain_id":    domainID,
		"local_part":   nil,
		"endpoint_ids": []string{"ep-1"},
	})
	require.Equal(t, http.StatusCreated, status)
	assert.Nil(t, catchAll["local_part"])

	for _, tc := range []struct {
		name    string
		err     error
		status  int
		code    string
		mustSay string
	}{
		{"invalid local part", routing.ErrInvalidLocalPart, http.StatusBadRequest, "validation", "local part"},
		{"invalid destination", fmt.Errorf("%w: %q", routing.ErrInvalidDestination, "x"), http.StatusBadRequest, "validation", "destination"},
		{"no destinations", routing.ErrNoDestinations, http.StatusBadRequest, "validation", "destination"},
		{"too many destinations", routing.ErrTooManyDestinations, http.StatusBadRequest, "validation", "10"},
		{"destination loop", routing.ErrDestinationLoop, http.StatusBadRequest, "validation", "loop"},
		{"no sinks", routing.ErrNoSinks, http.StatusBadRequest, "validation", "destination, endpoint or inbox"},
		{"catch-all destinations", routing.ErrCatchAllDestinations, http.StatusBadRequest, "validation", "endpoints and inboxes only"},
		{"too many endpoints", routing.ErrTooManyEndpoints, http.StatusBadRequest, "validation", fmt.Sprintf("%d endpoints", routing.MaxEndpoints)},
		{"invalid domain", routing.ErrInvalidDomain, http.StatusBadRequest, "validation", "domain"},
		{"address taken", routing.ErrAddressTaken, http.StatusConflict, "conflict", "exists"},
		{"unknown domain", routing.ErrNotFound, http.StatusNotFound, "not_found", "not found"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ts.routing.setAddAddressErr(tc.err)
			t.Cleanup(func() { ts.routing.setAddAddressErr(nil) })

			status, body := ts.do(t, http.MethodPost, "/v1/addresses", key, payload)
			assert.Equal(t, tc.status, status)
			assert.Equal(t, tc.code, body["error"])
			msg, _ := body["message"].(string)
			assert.Contains(t, msg, tc.mustSay)
			assert.NotContains(t, msg, "routing:", "the client must never see internal error text")
		})
	}
}

func TestAddresses_ListFiltersByDomainQuery(t *testing.T) {
	ts := newTestServer(t, Config{})
	key := ts.registerUser(t, "a@b.test")
	domainID := ts.addDomain(t, key, "example.com")
	otherID := ts.addDomain(t, key, "other.test")

	for _, id := range []string{domainID, otherID} {
		status, _ := ts.do(t, http.MethodPost, "/v1/addresses", key, map[string]any{
			"domain_id":    id,
			"local_part":   "hello",
			"destinations": []string{"me@dest.test"},
		})
		require.Equal(t, http.StatusCreated, status)
	}

	status, all := ts.doList(t, http.MethodGet, "/v1/addresses", key, nil)
	require.Equal(t, http.StatusOK, status)
	assert.Len(t, all, 2)
	called, got := ts.routing.listArgs()
	require.True(t, called)
	assert.Nil(t, got, "an absent ?domain must pass nil, not a pointer to the empty string")

	status, filtered := ts.doList(t, http.MethodGet, "/v1/addresses?domain="+domainID, key, nil)
	require.Equal(t, http.StatusOK, status)
	require.Len(t, filtered, 1)
	assert.Equal(t, domainID, filtered[0]["domain_id"])
	_, got = ts.routing.listArgs()
	require.NotNil(t, got)
	assert.Equal(t, domainID, *got)
}

func TestAddresses_PutAndDelete(t *testing.T) {
	ts := newTestServer(t, Config{})
	key := ts.registerUser(t, "a@b.test")
	domainID := ts.addDomain(t, key, "example.com")

	status, created := ts.do(t, http.MethodPost, "/v1/addresses", key, map[string]any{
		"domain_id":    domainID,
		"local_part":   "hello",
		"destinations": []string{"me@dest.test"},
	})
	require.Equal(t, http.StatusCreated, status)
	id := created["id"].(string)

	status, updated := ts.do(t, http.MethodPut, "/v1/addresses/"+id, key, map[string]any{
		"destinations": []string{"other@dest.test"},
		"enabled":      false,
	})
	require.Equal(t, http.StatusOK, status)
	assert.Equal(t, []any{"other@dest.test"}, updated["destinations"])
	assert.Equal(t, false, updated["enabled"])

	status, got := ts.do(t, http.MethodGet, "/v1/addresses/"+id, key, nil)
	require.Equal(t, http.StatusOK, status)
	assert.Equal(t, false, got["enabled"])

	// enabled is required, not optional-with-a-zero-value. PUT replaces the
	// whole alias, so an omitted field would decode to false and silently
	// disable an alias whose destinations the caller only meant to edit —
	// mail stops arriving and the response says 200.
	status, missing := ts.do(t, http.MethodPut, "/v1/addresses/"+id, key, map[string]any{
		"destinations": []string{"other@dest.test"},
	})
	require.Equal(t, http.StatusBadRequest, status)
	assert.Equal(t, "validation", missing["error"])
	assert.Equal(t, "enabled is required", missing["message"])

	// An explicit true is honoured, so the requirement is about the field
	// being present rather than about refusing to re-enable.
	status, reenabled := ts.do(t, http.MethodPut, "/v1/addresses/"+id, key, map[string]any{
		"destinations": []string{"other@dest.test"}, "enabled": true,
	})
	require.Equal(t, http.StatusOK, status)
	assert.Equal(t, true, reenabled["enabled"])

	status, _ = ts.do(t, http.MethodDelete, "/v1/addresses/"+id, key, nil)
	assert.Equal(t, http.StatusNoContent, status)

	status, body := ts.do(t, http.MethodGet, "/v1/addresses/"+id, key, nil)
	assert.Equal(t, http.StatusNotFound, status)
	assert.Equal(t, "not_found", body["error"])
}

// TestAddresses_EndpointIDsRoundTrip pins the wiring of endpoint_ids:
// endpoint_ids sent in the request body must reach the use case and come
// back out in the response, on both create and update. fakeRouting stores
// exactly what it is given, so this fails the moment the handler stops
// passing req.EndpointIDs through — e.g. if it started passing nil instead.
// TestAddresses_PutBasedOnAStaleVersionIsAConflict is the lost update a
// read-modify-write client would otherwise cause: one client removes a
// destination, another, working from the same read, disables the alias and
// sends back the destinations it read. Without the version, the removed
// destination is back.
func TestAddresses_PutBasedOnAStaleVersionIsAConflict(t *testing.T) {
	ts := newTestServer(t, Config{})
	key := ts.registerUser(t, "versions@b.test")
	domainID := ts.addDomain(t, key, "example.com")

	status, created := ts.do(t, http.MethodPost, "/v1/addresses", key, map[string]any{
		"domain_id":    domainID,
		"local_part":   "hello",
		"destinations": []string{"a@dest.test", "b@dest.test"},
	})
	require.Equal(t, http.StatusCreated, status)
	assert.EqualValues(t, 1, created["version"])
	id := created["id"].(string)

	status, updated := ts.do(t, http.MethodPut, "/v1/addresses/"+id, key, map[string]any{
		"destinations": []string{"a@dest.test"}, "enabled": true, "version": 1,
	})
	require.Equal(t, http.StatusOK, status)
	assert.EqualValues(t, 2, updated["version"])

	status, body := ts.do(t, http.MethodPut, "/v1/addresses/"+id, key, map[string]any{
		"destinations": []string{"a@dest.test", "b@dest.test"}, "enabled": false, "version": 1,
	})
	assert.Equal(t, http.StatusConflict, status)
	assert.Equal(t, "conflict", body["error"])

	status, got := ts.do(t, http.MethodGet, "/v1/addresses/"+id, key, nil)
	require.Equal(t, http.StatusOK, status)
	assert.Equal(t, []any{"a@dest.test"}, got["destinations"], "the removed destination must stay removed")
	assert.Equal(t, true, got["enabled"])
	assert.EqualValues(t, 2, got["version"])

	// Without a version the route replaces whatever is stored, as before.
	status, updated = ts.do(t, http.MethodPut, "/v1/addresses/"+id, key, map[string]any{
		"destinations": []string{"a@dest.test"}, "enabled": false,
	})
	require.Equal(t, http.StatusOK, status)
	assert.EqualValues(t, 3, updated["version"])

	// A version no address was ever at is a malformed request, not a conflict.
	status, body = ts.do(t, http.MethodPut, "/v1/addresses/"+id, key, map[string]any{
		"destinations": []string{"a@dest.test"}, "enabled": false, "version": -1,
	})
	assert.Equal(t, http.StatusBadRequest, status)
	assert.Equal(t, "validation", body["error"])
}

func TestAddresses_EndpointIDsRoundTrip(t *testing.T) {
	ts := newTestServer(t, Config{})
	key := ts.registerUser(t, "a@b.test")
	domainID := ts.addDomain(t, key, "example.com")

	status, created := ts.do(t, http.MethodPost, "/v1/addresses", key, map[string]any{
		"domain_id":    domainID,
		"local_part":   "hello",
		"destinations": []string{"me@dest.test"},
		"endpoint_ids": []string{"ep-1", "ep-2"},
	})
	require.Equal(t, http.StatusCreated, status)
	assert.Equal(t, []any{"ep-1", "ep-2"}, created["endpoint_ids"])
	id := created["id"].(string)

	status, got := ts.do(t, http.MethodGet, "/v1/addresses/"+id, key, nil)
	require.Equal(t, http.StatusOK, status)
	assert.Equal(t, []any{"ep-1", "ep-2"}, got["endpoint_ids"], "GetAddress must return what CreateAddress wrote")

	status, updated := ts.do(t, http.MethodPut, "/v1/addresses/"+id, key, map[string]any{
		"destinations": []string{"me@dest.test"},
		"endpoint_ids": []string{"ep-3"},
		"enabled":      true,
	})
	require.Equal(t, http.StatusOK, status)
	assert.Equal(t, []any{"ep-3"}, updated["endpoint_ids"])
}

// A claim whose record is published while the holder's is gone opens a
// contest, and the answer has to say two things a plain conflict does not:
// that the claim is not refused, and when to verify again.
func TestDomains_VerifyOfAContestedDomainSaysWhenToComeBack(t *testing.T) {
	ts := newTestServer(t, Config{})
	key := ts.registerUser(t, "a@b.test")
	id := ts.addDomain(t, key, "example.com")

	until := time.Date(2027, 1, 13, 9, 0, 0, 0, time.FixedZone("BRT", -3*3600))
	ts.routing.setVerifyErr(&routing.ContestedError{Until: until})
	t.Cleanup(func() { ts.routing.setVerifyErr(nil) })

	status, body := ts.do(t, http.MethodPost, "/v1/domains/"+id+"/verify", key, nil)
	require.Equal(t, http.StatusConflict, status)
	assert.Equal(t, "domain_contested", body["error"])
	assert.Contains(t, body["message"], "2027-01-13T12:00:00Z", "the time, in UTC")
	assert.NotContains(t, body["message"], "routing:", "never the error's own text")
}

// What the holder of a domain is shown about its record: since when it has
// been missing, and until when the claim is contested. Both are null in the
// ordinary case, and present as keys either way.
func TestDomains_ShowWhatIsKnownAboutTheHoldersRecord(t *testing.T) {
	ts := newTestServer(t, Config{})
	key := ts.registerUser(t, "a@b.test")
	id := ts.addDomain(t, key, "example.com")

	status, body := ts.do(t, http.MethodGet, "/v1/domains/"+id, key, nil)
	require.Equal(t, http.StatusOK, status)
	for _, field := range []string{"txt_missing_since", "contested_until"} {
		value, present := body[field]
		assert.True(t, present, field)
		assert.Nil(t, value, field)
	}

	missing := time.Date(2027, 1, 10, 9, 0, 0, 0, time.UTC)
	until := missing.Add(72 * time.Hour)
	ts.routing.mu.Lock()
	d := ts.routing.domains[id]
	d.Status, d.TXTMissingSince, d.ContestedUntil = routing.StatusVerified, &missing, &until
	ts.routing.domains[id] = d
	ts.routing.mu.Unlock()

	status, body = ts.do(t, http.MethodGet, "/v1/domains/"+id, key, nil)
	require.Equal(t, http.StatusOK, status)
	assert.Equal(t, "2027-01-10T09:00:00Z", body["txt_missing_since"])
	assert.Equal(t, "2027-01-13T09:00:00Z", body["contested_until"])

	status, all := ts.doList(t, http.MethodGet, "/v1/domains", key, nil)
	require.Equal(t, http.StatusOK, status)
	assert.Equal(t, "2027-01-13T09:00:00Z", all[0]["contested_until"])
}
