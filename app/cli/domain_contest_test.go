package cli

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/mailvault/mailvault/internal/apitest"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

var (
	recordMissingSince = time.Date(2027, 1, 10, 9, 0, 0, 0, time.UTC)
	contestEnds        = time.Date(2027, 1, 13, 9, 0, 0, 0, time.UTC)
)

// A claim that opened a contest is neither verified nor refused, and a
// script polling `domain verify` has to be able to tell: it is the one
// outcome where the right thing is to wait days, with the record in place.
func TestDomainVerify_AContestHasItsOwnExitCodeAndSaysWhenToComeBack(t *testing.T) {
	h := newHarness(t)
	h.registerAccount(t)
	addDomain(t, h, "example.com")
	h.store.SetVerifyError(apitest.Contested(contestEnds))

	code, stdout, stderr := h.run(t, "domain", "verify", "example.com")
	assert.Equal(t, 11, code)
	assert.Empty(t, stdout)
	assert.Contains(t, stderr, "2027-01-13T09:00:00Z")
	assert.Contains(t, stderr, "keep your record published")

	code, stdout, stderr = h.run(t, "--output", "json", "domain", "verify", "example.com")
	assert.Equal(t, 11, code)
	assert.Empty(t, stdout)
	var e struct{ Error string }
	require.NoError(t, json.Unmarshal([]byte(stderr), &e), stderr)
	assert.Equal(t, "domain_contested", e.Error)
}

// The TXT record used to be noise once the domain was verified. It is now
// what keeps the domain: the moment to say so is when the operator is about
// to tidy their DNS zone.
func TestDomainVerify_SaysToKeepTheTXTRecord(t *testing.T) {
	h := newHarness(t)
	h.registerAccount(t)
	addDomain(t, h, "example.com")

	code, stdout, stderr := h.run(t, "domain", "verify", "example.com")
	require.Equal(t, 0, code, stderr)
	assert.Contains(t, stderr, "Keep the TXT record published")
	assert.NotContains(t, stdout, "mailvault-verify=")
}

// The holder is told when the server has stopped finding its record, with
// the record to publish again, before anyone has claimed anything.
func TestDomainShow_WarnsTheHolderWhoseRecordIsMissing(t *testing.T) {
	h := newHarness(t)
	h.registerAccount(t)
	id := addDomain(t, h, "example.com")
	code, _, stderr := h.run(t, "domain", "verify", "example.com")
	require.Equal(t, 0, code, stderr)

	code, stdout, stderr := h.run(t, "domain", "show", "example.com")
	require.Equal(t, 0, code, stderr)
	assert.NotContains(t, stderr, "record", "nothing to warn about while the record is there")
	assert.NotContains(t, stdout, "mailvault-verify=")

	h.store.SetDomainRecord(id, &recordMissingSince, nil)

	code, stdout, stderr = h.run(t, "domain", "show", "example.com")
	require.Equal(t, 0, code, stderr)
	assert.Contains(t, stderr, "has not been found since 2027-01-10T09:00:00Z")
	assert.Contains(t, stdout, "mailvault-verify=", "the record to publish again")
	assert.NotContains(t, stderr, "No mail is being delivered")

	code, stdout, _ = h.run(t, "domain", "list")
	require.Equal(t, 0, code)
	assert.Contains(t, stdout, "verified (record missing)")

	code, stdout, stderr = h.run(t, "--output", "json", "domain", "show", "example.com")
	require.Equal(t, 0, code, stderr)
	assert.Empty(t, stderr, "JSON output carries it as a field, not as a message")
	var d struct {
		TXTMissingSince *time.Time `json:"txt_missing_since"`
		ContestedUntil  *time.Time `json:"contested_until"`
	}
	require.NoError(t, json.Unmarshal([]byte(stdout), &d))
	require.NotNil(t, d.TXTMissingSince)
	assert.True(t, d.TXTMissingSince.Equal(recordMissingSince))
	assert.Nil(t, d.ContestedUntil)
}

// A contest is the urgent case: mail has stopped, and there is a date after
// which the domain goes to someone else.
func TestDomainShow_WarnsTheHolderOfAContest(t *testing.T) {
	h := newHarness(t)
	h.registerAccount(t)
	id := addDomain(t, h, "example.com")
	code, _, stderr := h.run(t, "domain", "verify", "example.com")
	require.Equal(t, 0, code, stderr)
	h.store.SetDomainRecord(id, &recordMissingSince, &contestEnds)

	code, stdout, stderr := h.run(t, "domain", "show", "example.com")
	require.Equal(t, 0, code, stderr)
	assert.Contains(t, stderr, "Another account has proved")
	assert.Contains(t, stderr, "No mail is being delivered")
	assert.Contains(t, stderr, "2027-01-13T09:00:00Z")
	assert.Contains(t, stdout, "mailvault-verify=")

	code, stdout, _ = h.run(t, "domain", "list")
	require.Equal(t, 0, code)
	assert.Contains(t, stdout, "verified (contested)")
}

// The account that lost a domain is told what happened to it, and how to
// claim it back, instead of being shown the instructions for a new domain.
func TestDomainShow_SaysWhatHappenedToASupersededClaim(t *testing.T) {
	h := newHarness(t)
	h.registerAccount(t)
	id := addDomain(t, h, "example.com")
	h.store.SetDomainStatus(id, "superseded")

	code, stdout, stderr := h.run(t, "domain", "show", "example.com")
	require.Equal(t, 0, code, stderr)
	assert.Contains(t, stdout, "superseded")
	assert.Contains(t, stderr, "Another account now holds example.com")
	assert.Contains(t, stdout, "mailvault-verify=")
}
