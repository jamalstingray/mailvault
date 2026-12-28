package cli

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/mailvault/mailvault/internal/apitest"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// addDomain adds a domain through the CLI and returns its id.
func addDomain(t *testing.T, h *harness, name string) string {
	t.Helper()
	code, stdout, stderr := h.run(t, "--output", "json", "domain", "add", name)
	require.Equal(t, 0, code, stderr)
	var d struct{ ID string }
	require.NoError(t, json.Unmarshal([]byte(stdout), &d))
	require.NotEmpty(t, d.ID)
	return d.ID
}

func TestDomainAdd_PrintsTheTXTRecordToPublish(t *testing.T) {
	h := newHarness(t)
	h.registerAccount(t)

	code, stdout, stderr := h.run(t, "domain", "add", "example.com")
	require.Equal(t, 0, code, stderr)

	assert.Contains(t, stdout, "_mailvault.example.com", "the record name must be printed to copy")
	assert.Contains(t, stdout, "mailvault-verify=", "the record value must be printed to copy")
	assert.Contains(t, stdout, "mailvault domain verify example.com", "and the next command to run")
}

func TestDomainAdd_InvalidDomainExitsValidation(t *testing.T) {
	h := newHarness(t)
	h.registerAccount(t)

	code, _, _ := h.run(t, "domain", "add", "not a domain")
	assert.Equal(t, 6, code)
}

func TestDomainAdd_DuplicateExitsConflict(t *testing.T) {
	h := newHarness(t)
	h.registerAccount(t)
	addDomain(t, h, "example.com")

	code, _, _ := h.run(t, "domain", "add", "example.com")
	assert.Equal(t, 5, code)
}

func TestDomainList_TextAndJSON(t *testing.T) {
	h := newHarness(t)
	h.registerAccount(t)
	addDomain(t, h, "example.com")
	addDomain(t, h, "other.example")

	code, stdout, stderr := h.run(t, "domain", "list")
	require.Equal(t, 0, code, stderr)
	assert.Contains(t, stdout, "DOMAIN")
	assert.Contains(t, stdout, "example.com")
	assert.Contains(t, stdout, "other.example")

	code, stdout, stderr = h.run(t, "--output", "json", "domain", "list")
	require.Equal(t, 0, code, stderr)
	var ds []struct{ Domain, Status string }
	require.NoError(t, json.Unmarshal([]byte(stdout), &ds))
	assert.Len(t, ds, 2)
}

func TestDomainList_EmptyIsNotAnEmptyTable(t *testing.T) {
	h := newHarness(t)
	h.registerAccount(t)

	code, stdout, stderr := h.run(t, "domain", "list")
	require.Equal(t, 0, code)
	assert.Empty(t, strings.TrimSpace(stdout))
	assert.Contains(t, stderr, "No domains")

	// JSON mode still emits a value, and an empty array rather than null.
	code, stdout, _ = h.run(t, "--output", "json", "domain", "list")
	require.Equal(t, 0, code)
	assert.JSONEq(t, `[]`, stdout)
}

// TestDomainShow_AcceptsANameAndAnID is the point of the resolution layer.
func TestDomainShow_AcceptsANameAndAnID(t *testing.T) {
	h := newHarness(t)
	h.registerAccount(t)
	id := addDomain(t, h, "example.com")

	for _, arg := range []string{"example.com", "EXAMPLE.COM", id} {
		t.Run(arg, func(t *testing.T) {
			code, stdout, stderr := h.run(t, "--output", "json", "domain", "show", arg)
			require.Equal(t, 0, code, stderr)
			var d struct{ ID, Domain string }
			require.NoError(t, json.Unmarshal([]byte(stdout), &d))
			assert.Equal(t, id, d.ID)
			assert.Equal(t, "example.com", d.Domain)
		})
	}
}

// A domain added under an international name is the same domain to every
// command, whichever way the name is written afterwards: `domain add
// bücher.test` used to be followed by `domain show bücher.test` exiting 4.
func TestDomainCommands_TakeAnInternationalNameInEverySpelling(t *testing.T) {
	h := newHarness(t)
	h.registerAccount(t)
	id := addDomain(t, h, "bücher.test")
	other := addDomain(t, h, "bucher.test")
	require.NotEqual(t, id, other)

	spellings := []string{"bücher.test", "BÜCHER.TEST", " Bücher.Test. ", "xn--bcher-kva.test", "XN--BCHER-KVA.TEST"}
	for _, name := range spellings {
		t.Run("show "+name, func(t *testing.T) {
			code, stdout, stderr := h.run(t, "--output", "json", "domain", "show", name)
			require.Equal(t, 0, code, stderr)
			var d struct{ ID, Domain string }
			require.NoError(t, json.Unmarshal([]byte(stdout), &d))
			assert.Equal(t, id, d.ID)
			assert.Equal(t, "xn--bcher-kva.test", d.Domain)
		})
	}

	// The commands that act on a name act on that domain, not its lookalike.
	code, stdout, stderr := h.run(t, "--output", "json", "domain", "verify", "Bücher.test")
	require.Equal(t, 0, code, stderr)
	var verified struct{ ID string }
	require.NoError(t, json.Unmarshal([]byte(stdout), &verified))
	assert.Equal(t, id, verified.ID)

	code, stdout, stderr = h.run(t, "--output", "json", "addr", "add", "hi@BÜCHER.test", "--to", "me@example.org")
	require.Equal(t, 0, code, stderr)
	var added struct{ ID, Domain string }
	require.NoError(t, json.Unmarshal([]byte(stdout), &added))
	assert.Equal(t, "xn--bcher-kva.test", added.Domain)

	for _, name := range []string{"hi@bücher.test", "hi@xn--bcher-kva.test"} {
		code, stdout, stderr = h.run(t, "--output", "json", "addr", "show", name)
		require.Equal(t, 0, code, stderr)
		var shown struct{ ID string }
		require.NoError(t, json.Unmarshal([]byte(stdout), &shown))
		assert.Equal(t, added.ID, shown.ID, name)
	}
	code, _, _ = h.run(t, "addr", "show", "hi@bucher.test")
	assert.Equal(t, 4, code, "the lookalike domain has no such address")

	code, _, stderr = h.run(t, "domain", "rm", "bücher.test", "--force")
	require.Equal(t, 0, code, stderr)
	code, _, _ = h.run(t, "domain", "show", "xn--bcher-kva.test")
	assert.Equal(t, 4, code, "the domain named was the one removed")
	code, stdout, stderr = h.run(t, "--output", "json", "domain", "show", "bucher.test")
	require.Equal(t, 0, code, stderr)
	var kept struct{ ID string }
	require.NoError(t, json.Unmarshal([]byte(stdout), &kept))
	assert.Equal(t, other, kept.ID, "and its lookalike was left alone")
}

// A name no domain could have, and one that is close to a claimed name but
// is not it, are both "no such domain".
func TestDomainShow_ANameThatIsNotADomainOrNotThisOneExitsNotFound(t *testing.T) {
	h := newHarness(t)
	h.registerAccount(t)
	addDomain(t, h, "bücher.test")

	for _, name := range []string{"bucher.test", "buecher.test", "bücher..test", "bü cher.test", "bücher.test\u3002"} {
		t.Run(name, func(t *testing.T) {
			code, _, stderr := h.run(t, "domain", "show", name)
			assert.Equal(t, 4, code)
			assert.Contains(t, stderr, "no such domain")
		})
	}
}

func TestDomainShow_UnknownNameExitsNotFound(t *testing.T) {
	h := newHarness(t)
	h.registerAccount(t)

	code, _, stderr := h.run(t, "domain", "show", "absent.example")
	assert.Equal(t, 4, code)
	assert.Contains(t, stderr, "no such domain")
	assert.Contains(t, stderr, "absent.example")
}

func TestDomainVerify_SucceedsAndReportsFailure(t *testing.T) {
	h := newHarness(t)
	h.registerAccount(t)
	addDomain(t, h, "example.com")

	code, stdout, stderr := h.run(t, "domain", "verify", "example.com")
	require.Equal(t, 0, code, stderr)
	assert.Contains(t, stdout, "verified")

	// A missing TXT record has its own exit code, so a polling script can
	// tell "not published yet" from "bad input".
	h.store.SetVerifyError(apitest.ErrVerificationFailed)
	code, _, stderr = h.run(t, "domain", "verify", "example.com")
	assert.Equal(t, 8, code)
	assert.Contains(t, stderr, "TXT record")

	// A resolver outage is retryable and must not look like a failed check.
	h.store.SetVerifyError(apitest.ErrDNSUnavailable)
	code, _, _ = h.run(t, "domain", "verify", "example.com")
	assert.Equal(t, 7, code)
}

func TestDomainRm_NeedsForceWithoutATerminal(t *testing.T) {
	h := newHarness(t)
	h.registerAccount(t)
	addDomain(t, h, "example.com")

	code, _, stderr := h.run(t, "domain", "rm", "example.com")
	assert.Equal(t, 2, code)
	assert.Contains(t, stderr, "--force")

	code, _, stderr = h.run(t, "domain", "rm", "example.com", "--force")
	require.Equal(t, 0, code, stderr)

	code, _, _ = h.run(t, "domain", "show", "example.com")
	assert.Equal(t, 4, code)
}

func TestDomainCommands_RequireAKey(t *testing.T) {
	h := newHarness(t)

	code, _, _ := h.run(t, "--api-url", h.srv.URL, "domain", "list")
	assert.Equal(t, 3, code, "no key configured is an authentication failure")
}

// TestDomainAdd_PrintsTheMXRecordWhenTheServerDeclaresOne covers the other
// half of setting a domain up. The TXT record only proves ownership; until an
// MX record points at the server, nothing is delivered — and the client
// cannot work the MX out for itself, because the API's own address says
// nothing about where mail is accepted.
func TestDomainAdd_PrintsTheMXRecordWhenTheServerDeclaresOne(t *testing.T) {
	h := newHarnessWithConfig(t, apitest.Config{MXHost: "mx.example.net"})
	h.registerAccount(t)

	code, stdout, stderr := h.run(t, "domain", "add", "example.com")
	require.Equal(t, 0, code, stderr)

	assert.Contains(t, stdout, "MX record", "the user must be told an MX is needed")
	assert.Contains(t, stdout, "mx.example.net", "and where to point it")
	assert.Contains(t, stdout, "example.com", "and on which name")
	assert.Contains(t, stdout, "10", "with a priority, which DNS panels require")

	// The TXT record is still the first instruction; both are needed.
	assert.Contains(t, stdout, "_mailvault.example.com")
	assert.Contains(t, stdout, "mailvault-verify=")
}

// TestDomainAdd_OmitsTheMXRecordWhenTheServerDeclaresNone is the safety half.
// A deployment that has not declared an MX must produce no MX instruction at
// all, rather than a plausible-looking guess: a wrong MX record silently
// black-holes every message sent to the domain.
func TestDomainAdd_OmitsTheMXRecordWhenTheServerDeclaresNone(t *testing.T) {
	h := newHarness(t)
	h.registerAccount(t)

	code, stdout, stderr := h.run(t, "domain", "add", "example.com")
	require.Equal(t, 0, code, stderr)

	assert.NotContains(t, stdout, "MX record", "no MX declared must mean no MX instruction")
	assert.Contains(t, stdout, "_mailvault.example.com", "the TXT instruction is unaffected")
}

// TestDomainVerify_PrintsTheMXRecord covers the moment the MX becomes the
// only thing left to do: ownership is proven, and mail still will not arrive
// until the record exists.
func TestDomainVerify_PrintsTheMXRecord(t *testing.T) {
	h := newHarnessWithConfig(t, apitest.Config{MXHost: "mx.example.net"})
	h.registerAccount(t)
	addDomain(t, h, "example.com")

	code, stdout, stderr := h.run(t, "domain", "verify", "example.com")
	require.Equal(t, 0, code, stderr)

	assert.Contains(t, stdout, "verified")
	assert.Contains(t, stdout, "MX record")
	assert.Contains(t, stdout, "mx.example.net")
	assert.NotContains(t, stdout, "mailvault-verify=",
		"the TXT record has done its job and is noise once verified")
}
