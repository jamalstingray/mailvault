package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"sync"
	"testing"

	"github.com/mailvault/mailvault/pkg/mailvault"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// testAgeRecipient is a verified age recipient, so tests that pass it
// exercise the real server-side key validation rather than skip it.
const testAgeRecipient = "age1ql3z7hjy54pw3hyww5ayyfg7zqgvc7w3j2elw8zmrj2kg5sfn9aqmcac8p"

// addEndpoint adds an endpoint through the CLI and returns its id. The fake
// Challenger behind the harness always succeeds, so every endpoint created
// this way comes back verified immediately - see TestPrintEndpointResult_*
// below for how the pending-state rendering is tested instead.
func addEndpoint(t *testing.T, h *harness, name string) string {
	t.Helper()
	code, stdout, stderr := h.run(t, "--output", "json", "endpoint", "add", name,
		"--url", "https://hooks.test/"+name, "--key", testAgeRecipient)
	require.Equal(t, 0, code, stderr)
	var e struct{ ID string }
	require.NoError(t, json.Unmarshal([]byte(stdout), &e))
	require.NotEmpty(t, e.ID)
	return e.ID
}

func TestEndpointAdd_PrintsTheVerifiedState(t *testing.T) {
	h := newHarness(t)
	h.registerAccount(t)

	code, stdout, stderr := h.run(t, "endpoint", "add", "prod",
		"--url", "https://hooks.test/m", "--key", testAgeRecipient)
	require.Equal(t, 0, code, stderr)

	assert.Contains(t, stdout, "prod")
	assert.Contains(t, stdout, "verified")
	// A verified endpoint must not carry the pending-verification
	// instructions - those belong only to an endpoint that still needs them.
	assert.NotContains(t, stdout, "endpoint.verify")
}

func TestEndpointAdd_JSON(t *testing.T) {
	h := newHarness(t)
	h.registerAccount(t)

	code, stdout, stderr := h.run(t, "--output", "json", "endpoint", "add", "prod",
		"--url", "https://hooks.test/m", "--key", testAgeRecipient)
	require.Equal(t, 0, code, stderr)

	var e mailvault.Endpoint
	require.NoError(t, json.Unmarshal([]byte(stdout), &e))
	assert.Equal(t, "prod", e.Name)
	assert.True(t, e.Encrypt)
	assert.Equal(t, "verified", e.State)
}

func TestEndpointAdd_RequiresAKeyUnlessNoEncryptIsGiven(t *testing.T) {
	h := newHarness(t)
	h.registerAccount(t)

	code, _, stderr := h.run(t, "endpoint", "add", "prod", "--url", "https://hooks.test/m")
	assert.Equal(t, 2, code)
	assert.Contains(t, stderr, "--key")
}

func TestEndpointAdd_KeyAndNoEncryptAreMutuallyExclusive(t *testing.T) {
	h := newHarness(t)
	h.registerAccount(t)

	code, _, stderr := h.run(t, "endpoint", "add", "prod",
		"--url", "https://hooks.test/m", "--key", testAgeRecipient, "--no-encrypt")
	assert.Equal(t, 2, code)
	assert.Contains(t, stderr, "--key")
	assert.Contains(t, stderr, "--no-encrypt")
}

func TestEndpointAdd_NoEncryptSucceedsWithoutAKey(t *testing.T) {
	h := newHarness(t)
	h.registerAccount(t)

	code, _, stderr := h.run(t, "endpoint", "add", "plain",
		"--url", "https://hooks.test/m", "--no-encrypt")
	require.Equal(t, 0, code, stderr)
}

func TestEndpointAdd_WarnsLoudlyWhenEncryptionIsOff(t *testing.T) {
	h := newHarness(t)
	h.registerAccount(t)

	code, _, stderr := h.run(t, "endpoint", "add", "plain",
		"--url", "https://hooks.test/m", "--no-encrypt")
	require.Equal(t, 0, code, stderr)
	assert.Contains(t, strings.ToLower(stderr), "not encrypted",
		"a plaintext endpoint must warn every time it is shown, not just note it in passing")
}

func TestEndpointAdd_EncryptedDoesNotWarn(t *testing.T) {
	h := newHarness(t)
	h.registerAccount(t)

	code, _, stderr := h.run(t, "endpoint", "add", "prod",
		"--url", "https://hooks.test/m", "--key", testAgeRecipient)
	require.Equal(t, 0, code, stderr)
	assert.NotContains(t, strings.ToLower(stderr), "not encrypted")
}

func TestEndpointList_TextJSONAndEmpty(t *testing.T) {
	h := newHarness(t)
	h.registerAccount(t)

	code, stdout, stderr := h.run(t, "endpoint", "list")
	require.Equal(t, 0, code)
	assert.Empty(t, strings.TrimSpace(stdout))
	assert.Contains(t, stderr, "No endpoints")

	code, stdout, _ = h.run(t, "--output", "json", "endpoint", "list")
	require.Equal(t, 0, code)
	assert.JSONEq(t, `[]`, stdout)

	addEndpoint(t, h, "prod")

	code, stdout, stderr = h.run(t, "endpoint", "list")
	require.Equal(t, 0, code, stderr)
	assert.Contains(t, stdout, "NAME")
	assert.Contains(t, stdout, "prod")
	assert.Contains(t, stdout, "verified")
}

// TestEndpointList_WarnsWhenAnyListedEndpointIsUnencrypted covers the one
// display path that didn't carry the loud unencrypted warning: list is the
// natural place an operator audits "is anything of mine going out
// unencrypted?", so it needs the same warning add/show/verify/update all
// give, just as one summary line rather than one per row.
func TestEndpointList_WarnsWhenAnyListedEndpointIsUnencrypted(t *testing.T) {
	h := newHarness(t)
	h.registerAccount(t)
	addEndpoint(t, h, "prod")
	code, _, stderr := h.run(t, "endpoint", "add", "plain", "--url", "https://hooks.test/plain", "--no-encrypt")
	require.Equal(t, 0, code, stderr)

	code, _, stderr = h.run(t, "endpoint", "list")
	require.Equal(t, 0, code, stderr)
	assert.Contains(t, strings.ToLower(stderr), "not encrypted")
	assert.Contains(t, stderr, "1", "exactly one of the two listed endpoints is unencrypted")
}

func TestEndpointList_NoWarningWhenEveryListedEndpointIsEncrypted(t *testing.T) {
	h := newHarness(t)
	h.registerAccount(t)
	addEndpoint(t, h, "prod")

	code, _, stderr := h.run(t, "endpoint", "list")
	require.Equal(t, 0, code, stderr)
	assert.Empty(t, stderr)
}

// TestEndpointList_JSONStaysValidWhenSomeAreUnencrypted pins that the
// summary warning is a text-mode-only concern: --output json must still be
// exactly one clean JSON value, with the plaintext endpoint's encrypt:false
// visible in the data itself rather than as prose mixed into stdout.
func TestEndpointList_JSONStaysValidWhenSomeAreUnencrypted(t *testing.T) {
	h := newHarness(t)
	h.registerAccount(t)
	addEndpoint(t, h, "prod")
	code, _, stderr := h.run(t, "endpoint", "add", "plain", "--url", "https://hooks.test/plain", "--no-encrypt")
	require.Equal(t, 0, code, stderr)

	code, stdout, stderr := h.run(t, "--output", "json", "endpoint", "list")
	require.Equal(t, 0, code, stderr)

	var items []mailvault.Endpoint
	require.NoError(t, json.Unmarshal([]byte(stdout), &items), "stdout must be exactly one clean JSON value: %q", stdout)
	require.Len(t, items, 2)
	var sawPlain bool
	for _, e := range items {
		if e.Name == "plain" {
			sawPlain = true
			assert.False(t, e.Encrypt)
		}
	}
	assert.True(t, sawPlain)
}

func TestEndpointShow_AcceptsANameAndAnID(t *testing.T) {
	h := newHarness(t)
	h.registerAccount(t)
	id := addEndpoint(t, h, "prod")

	for _, arg := range []string{"prod", id} {
		t.Run(arg, func(t *testing.T) {
			code, stdout, stderr := h.run(t, "--output", "json", "endpoint", "show", arg)
			require.Equal(t, 0, code, stderr)
			var e struct{ ID string }
			require.NoError(t, json.Unmarshal([]byte(stdout), &e))
			assert.Equal(t, id, e.ID)
		})
	}
}

func TestEndpointShow_UnknownNameIsNotFound(t *testing.T) {
	h := newHarness(t)
	h.registerAccount(t)

	code, _, stderr := h.run(t, "endpoint", "show", "absent")
	assert.Equal(t, 4, code)
	assert.Contains(t, stderr, "absent")
}

func TestEndpointVerify_ResolvesANameToAnID(t *testing.T) {
	h := newHarness(t)
	h.registerAccount(t)
	addEndpoint(t, h, "prod")

	code, stdout, stderr := h.run(t, "endpoint", "verify", "prod")
	require.Equal(t, 0, code, stderr)
	assert.Contains(t, stdout, "verified")
}

func TestEndpointUpdate_PreservesEncryptionWhenOnlyTheURLChanges(t *testing.T) {
	h := newHarness(t)
	h.registerAccount(t)
	addEndpoint(t, h, "prod")

	code, stdout, stderr := h.run(t, "--output", "json", "endpoint", "update", "prod",
		"--url", "https://hooks.test/new")
	require.Equal(t, 0, code, stderr)

	var e mailvault.Endpoint
	require.NoError(t, json.Unmarshal([]byte(stdout), &e))
	assert.Equal(t, "https://hooks.test/new", e.URL)
	assert.True(t, e.Encrypt, "changing the url alone must not silently turn off encryption")
}

func TestEndpointUpdate_NoEncryptTurnsEncryptionOff(t *testing.T) {
	h := newHarness(t)
	h.registerAccount(t)
	addEndpoint(t, h, "prod")

	code, stdout, stderr := h.run(t, "--output", "json", "endpoint", "update", "prod", "--no-encrypt")
	require.Equal(t, 0, code, stderr)

	var e mailvault.Endpoint
	require.NoError(t, json.Unmarshal([]byte(stdout), &e))
	assert.False(t, e.Encrypt)
}

// With the encryption turned off there is no key in use, and none is left on
// the endpoint to suggest otherwise.
func TestEndpointUpdate_NoEncryptAlsoDropsTheKey(t *testing.T) {
	h := newHarness(t)
	h.registerAccount(t)
	addEndpoint(t, h, "prod")

	// What the command sends is what is pinned here: the server refuses a
	// key sent with encryption off, so the command has to clear it itself.
	var sent mailvault.AddEndpointInput
	apiURL := h.proxy(t, func(_ http.ResponseWriter, r *http.Request) bool {
		if r.Method == http.MethodPatch {
			body, err := io.ReadAll(r.Body)
			assert.NoError(t, err)
			assert.NoError(t, json.Unmarshal(body, &sent))
			r.Body = io.NopCloser(bytes.NewReader(body))
		}
		return false
	})

	code, stdout, stderr := h.run(t, "--api-url", apiURL, "--output", "json", "endpoint", "update", "prod", "--no-encrypt")
	require.Equal(t, 0, code, stderr)

	assert.Equal(t, "prod", sent.Name, "the update was seen")
	require.NotNil(t, sent.Encrypt, "the choice is sent, not left for the server to make")
	assert.False(t, *sent.Encrypt)
	assert.Empty(t, sent.AgeRecipient)

	var e mailvault.Endpoint
	require.NoError(t, json.Unmarshal([]byte(stdout), &e))
	assert.Empty(t, e.AgeRecipient)
}

func TestEndpointUpdate_FormatChangesOnlyWhenNamed(t *testing.T) {
	h := newHarness(t)
	h.registerAccount(t)
	addEndpoint(t, h, "prod")

	var e mailvault.Endpoint
	code, stdout, stderr := h.run(t, "--output", "json", "endpoint", "show", "prod")
	require.Equal(t, 0, code, stderr)
	require.NoError(t, json.Unmarshal([]byte(stdout), &e))
	require.Equal(t, "json", e.Format, "the format an endpoint is created with")

	code, stdout, stderr = h.run(t, "--output", "json", "endpoint", "update", "prod", "--format", "raw")
	require.Equal(t, 0, code, stderr)
	require.NoError(t, json.Unmarshal([]byte(stdout), &e))
	assert.Equal(t, "raw", e.Format)

	// And it stays as it was set when something else is changed.
	code, stdout, stderr = h.run(t, "--output", "json", "endpoint", "update", "prod", "--url", "https://hooks.test/new")
	require.Equal(t, 0, code, stderr)
	require.NoError(t, json.Unmarshal([]byte(stdout), &e))
	assert.Equal(t, "raw", e.Format, "changing the url alone must not put the format back")
}

// TestEndpointUpdate_ReportsAConflictWhenTheEndpointChangedSinceItWasRead:
// update reads the endpoint, changes the fields named on the command line
// and sends the whole configuration back. If someone edits the endpoint in
// between, sending it back would undo their edit without a word. The proxy
// below makes that edit at exactly that moment.
func TestEndpointUpdate_ReportsAConflictWhenTheEndpointChangedSinceItWasRead(t *testing.T) {
	h := newHarness(t)
	h.registerAccount(t)
	id := addEndpoint(t, h, "prod")

	var once sync.Once
	apiURL := h.proxy(t, func(_ http.ResponseWriter, r *http.Request) bool {
		if r.Method == http.MethodPatch {
			once.Do(func() {
				_, err := h.client(t).UpdateEndpoint(context.Background(), id, mailvault.AddEndpointInput{
					URL: "https://hooks.test/elsewhere", AgeRecipient: testAgeRecipient, Encrypt: new(true), Format: "json",
				})
				require.NoError(t, err)
			})
		}
		return false
	})

	code, stdout, stderr := h.run(t, "--api-url", apiURL, "endpoint", "update", "prod", "--format", "raw")
	assert.Equal(t, 5, code, "stdout: %s\nstderr: %s", stdout, stderr)
	assert.Empty(t, stdout)
	assert.Contains(t, stderr, "changed since it was read")

	// The other edit is intact, and this one left nothing behind.
	code, stdout, stderr = h.run(t, "--output", "json", "endpoint", "show", "prod")
	require.Equal(t, 0, code, stderr)
	var e mailvault.Endpoint
	require.NoError(t, json.Unmarshal([]byte(stdout), &e))
	assert.Equal(t, "https://hooks.test/elsewhere", e.URL)
	assert.Equal(t, "json", e.Format)

	// Run again, now reading the current version, and it goes through.
	code, _, stderr = h.run(t, "endpoint", "update", "prod", "--format", "raw")
	assert.Equal(t, 0, code, stderr)
}

func TestEndpointUpdate_KeyAndNoEncryptAreMutuallyExclusive(t *testing.T) {
	h := newHarness(t)
	h.registerAccount(t)
	addEndpoint(t, h, "prod")

	code, _, stderr := h.run(t, "endpoint", "update", "prod", "--key", testAgeRecipient, "--no-encrypt")
	assert.Equal(t, 2, code)
	assert.Contains(t, stderr, "--key")
	assert.Contains(t, stderr, "--no-encrypt")
}

func TestEndpointRm_NeedsForceWithoutATerminal(t *testing.T) {
	h := newHarness(t)
	h.registerAccount(t)
	addEndpoint(t, h, "prod")

	code, _, stderr := h.run(t, "endpoint", "rm", "prod")
	assert.Equal(t, 2, code)
	assert.Contains(t, stderr, "--force")

	code, _, stderr = h.run(t, "endpoint", "rm", "prod", "--force")
	require.Equal(t, 0, code, stderr)

	code, _, _ = h.run(t, "endpoint", "show", "prod")
	assert.Equal(t, 4, code)
}

// --- Rendering, tested directly ---------------------------------------
//
// internal/apitest's Challenger always succeeds (see its own comment), so
// nothing reachable through the harness ever comes back "pending": there is
// no way, from this package, to make the real server persist that state.
// The behaviours below are entirely the CLI's own - what it prints for a
// given Endpoint value - so they are tested directly against
// printEndpointResult rather than by trying to manufacture a pending
// endpoint over HTTP.

func TestPrintEndpointResult_PendingExplainsWhatTheEndpointMustAnswer(t *testing.T) {
	var buf bytes.Buffer
	g := &globals{stdout: &buf, stderr: io.Discard, output: "text"}

	printEndpointResult(g, mailvault.Endpoint{
		Name: "prod", URL: "https://hooks.test/m", Format: "json", Encrypt: true, State: "pending",
	})

	out := buf.String()
	assert.Contains(t, out, "pending")
	assert.Contains(t, out, "endpoint.verify")
	assert.Contains(t, out, `{"token"`)
	assert.Contains(t, out, "mailvault endpoint verify prod")
}

func TestPrintEndpointResult_VerifiedPrintsNoPendingHelp(t *testing.T) {
	var buf bytes.Buffer
	g := &globals{stdout: &buf, stderr: io.Discard, output: "text"}

	printEndpointResult(g, mailvault.Endpoint{Name: "prod", Encrypt: true, State: "verified"})

	assert.NotContains(t, buf.String(), "endpoint.verify")
}

func TestPrintEndpointResult_WarnsLoudlyWhenNotEncrypted(t *testing.T) {
	var stdout, stderr bytes.Buffer
	g := &globals{stdout: &stdout, stderr: &stderr, output: "text"}

	printEndpointResult(g, mailvault.Endpoint{Name: "plain", Encrypt: false, State: "verified"})

	assert.Contains(t, strings.ToLower(stderr.String()), "not encrypted")
}

func TestPrintEndpointResult_EncryptedPrintsNoWarning(t *testing.T) {
	var stdout, stderr bytes.Buffer
	g := &globals{stdout: &stdout, stderr: &stderr, output: "text"}

	printEndpointResult(g, mailvault.Endpoint{Name: "prod", Encrypt: true, State: "verified"})

	assert.Empty(t, stderr.String())
}

func TestEndpointRows_ShowsStateAndHealth(t *testing.T) {
	rows := endpointRows([]mailvault.Endpoint{
		{Name: "prod", URL: "https://a.test/m", Format: "json", Encrypt: true, State: "verified"},
		{Name: "flaky", URL: "https://b.test/m", Format: "raw", Encrypt: false, State: "pending",
			ConsecutiveFailures: 7, LastError: "endpoint replied 500"},
	})

	require.Len(t, rows, 2)
	assert.Contains(t, rows[0], "prod")
	assert.Contains(t, rows[0], "verified")

	flat := strings.Join(rows[1], " ")
	assert.Contains(t, flat, "flaky")
	assert.Contains(t, flat, "pending")
	assert.Contains(t, flat, "7")
	assert.Contains(t, flat, "endpoint replied 500")
}

// --- addr --to/--endpoint ------------------------------------------------

func TestAddrAdd_SendsEndpointIDs(t *testing.T) {
	h := newHarness(t)
	setupDomain(t, h)
	epID := addEndpoint(t, h, "prod")

	code, stdout, stderr := h.run(t, "--output", "json", "addr", "add", "hi@example.com", "--endpoint", "prod")
	require.Equal(t, 0, code, stderr)

	var a struct {
		Destinations []string `json:"destinations"`
		EndpointIDs  []string `json:"endpoint_ids"`
	}
	require.NoError(t, json.Unmarshal([]byte(stdout), &a))
	assert.Equal(t, []string{epID}, a.EndpointIDs)
	assert.Empty(t, a.Destinations)
}

func TestAddrAdd_RequiresAtLeastOneSink(t *testing.T) {
	h := newHarness(t)
	setupDomain(t, h)

	code, _, stderr := h.run(t, "addr", "add", "hi@example.com")
	assert.Equal(t, 2, code)
	assert.Contains(t, stderr, "--to")
	assert.Contains(t, stderr, "--endpoint")
}

func TestAddrAdd_ToAloneStillWorks(t *testing.T) {
	h := newHarness(t)
	setupDomain(t, h)

	code, _, stderr := h.run(t, "addr", "add", "hi@example.com", "--to", "you@gmail.com")
	assert.Equal(t, 0, code, stderr)
}

func TestAddrAdd_UnknownEndpointIsNotFound(t *testing.T) {
	h := newHarness(t)
	setupDomain(t, h)

	code, _, stderr := h.run(t, "addr", "add", "hi@example.com", "--endpoint", "absent")
	assert.Equal(t, 4, code)
	assert.Contains(t, stderr, "absent")
}

func TestAddrList_ShowsAttachedEndpoints(t *testing.T) {
	h := newHarness(t)
	setupDomain(t, h)
	addEndpoint(t, h, "prod")

	code, _, stderr := h.run(t, "addr", "add", "hi@example.com", "--endpoint", "prod", "--to", "you@gmail.com")
	require.Equal(t, 0, code, stderr)

	code, stdout, stderr := h.run(t, "addr", "list")
	require.Equal(t, 0, code, stderr)
	assert.Contains(t, stdout, "ENDPOINTS")
	assert.Contains(t, stdout, "prod")
	assert.Contains(t, stdout, "you@gmail.com")
}

func TestAddrShow_ShowsAttachedEndpoints(t *testing.T) {
	h := newHarness(t)
	setupDomain(t, h)
	addEndpoint(t, h, "prod")

	code, _, stderr := h.run(t, "addr", "add", "hi@example.com", "--endpoint", "prod")
	require.Equal(t, 0, code, stderr)

	code, stdout, stderr := h.run(t, "addr", "show", "hi@example.com")
	require.Equal(t, 0, code, stderr)
	assert.Contains(t, stdout, "endpoints:")
	assert.Contains(t, stdout, "prod")
}

func TestAddrSet_ChangesAttachedEndpoints(t *testing.T) {
	h := newHarness(t)
	setupDomain(t, h)
	addEndpoint(t, h, "prod")
	addEndpoint(t, h, "backup")

	code, _, stderr := h.run(t, "addr", "add", "hi@example.com", "--endpoint", "prod")
	require.Equal(t, 0, code, stderr)

	code, stdout, stderr := h.run(t, "--output", "json", "addr", "set", "hi@example.com", "--endpoint", "backup")
	require.Equal(t, 0, code, stderr)

	var a struct {
		EndpointIDs []string `json:"endpoint_ids"`
	}
	require.NoError(t, json.Unmarshal([]byte(stdout), &a))
	require.Len(t, a.EndpointIDs, 1)

	code, stdout, stderr = h.run(t, "--output", "json", "endpoint", "show", "backup")
	require.Equal(t, 0, code, stderr)
	var backup struct{ ID string }
	require.NoError(t, json.Unmarshal([]byte(stdout), &backup))
	assert.Equal(t, backup.ID, a.EndpointIDs[0])
}

func TestAddrSet_WithNeitherToNorEndpointNorEnableIsAUsageError(t *testing.T) {
	h := newHarness(t)
	setupDomain(t, h)
	code, _, stderr := h.run(t, "addr", "add", "hi@example.com", "--to", "a@x.com")
	require.Equal(t, 0, code, stderr)

	code, _, stderr = h.run(t, "addr", "set", "hi@example.com")
	assert.Equal(t, 2, code)
	assert.Contains(t, stderr, "nothing to change")
}

// TestEndpoint_TheGoClientAndTheServerAgreeOnEncryption runs the Go client
// against the real API for every way an input can say, or not say, whether
// to encrypt. The command line already refuses the ambiguous ones before a
// request is made (--key or --no-encrypt, never both); this is the same
// rule for a program that builds the input itself.
func TestEndpoint_TheGoClientAndTheServerAgreeOnEncryption(t *testing.T) {
	cases := []struct {
		name    string
		encrypt *bool
		key     string
		ok      bool
	}{
		{"unset, with a key", nil, testAgeRecipient, false},
		{"unset, no key: the zero value", nil, "", false},
		{"true, with a key", new(true), testAgeRecipient, true},
		{"true, no key", new(true), "", false},
		{"false, with a key", new(false), testAgeRecipient, false},
		{"false, no key", new(false), "", true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := newHarness(t)
			h.registerAccount(t)
			c := h.client(t)
			in := mailvault.AddEndpointInput{
				Name: "prod", URL: "https://hooks.test/m", AgeRecipient: tc.key, Encrypt: tc.encrypt, Format: "json",
			}

			added, err := c.AddEndpoint(context.Background(), in)
			if !tc.ok {
				var apiErr *mailvault.Error
				require.ErrorAs(t, err, &apiErr)
				assert.Equal(t, mailvault.CodeValidation, apiErr.Code)
				all, err := c.ListEndpoints(context.Background())
				require.NoError(t, err)
				assert.Empty(t, all, "a refused create must store nothing")
			} else {
				require.NoError(t, err)
				assert.Equal(t, *tc.encrypt, added.Encrypt)
				assert.Equal(t, tc.key, added.AgeRecipient)
			}

			// The same input as an update of an endpoint that encrypts.
			id := addEndpoint(t, h, "existing")
			updated, err := c.UpdateEndpoint(context.Background(), id, in)
			if tc.ok {
				require.NoError(t, err)
				assert.Equal(t, *tc.encrypt, updated.Encrypt)
				return
			}
			require.Error(t, err)
			after, err := c.GetEndpoint(context.Background(), id)
			require.NoError(t, err)
			assert.True(t, after.Encrypt, "a refused update must not turn encryption off")
			assert.Equal(t, testAgeRecipient, after.AgeRecipient)
		})
	}
}

// TestEndpointAdd_WithoutAURLIsAUsageError: a command that was typed wrong
// exits 2 and names its error "usage", whichever part of it was wrong.
// Cobra's own check for a flag marked required reports it as any other
// error, which a script reads as exit 1, "the server failed".
func TestEndpointAdd_WithoutAURLIsAUsageError(t *testing.T) {
	code, stdout, stderr := run(t, "endpoint", "add", "prod")
	assert.Equal(t, 2, code)
	assert.Empty(t, stdout)
	assert.Contains(t, stderr, "--url")

	code, stdout, stderr = run(t, "--output", "json", "endpoint", "add", "prod")
	assert.Equal(t, 2, code)
	assert.Empty(t, stdout)
	assert.JSONEq(t, `{"error":"usage","message":"--url is required"}`, stderr)
}
