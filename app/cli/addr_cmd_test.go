package cli

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestSplitDestinations(t *testing.T) {
	tests := []struct {
		name string
		in   []string
		want []string
	}{
		{"one value", []string{"a@x.com"}, []string{"a@x.com"}},
		{"repeated flag", []string{"a@x.com", "b@y.com"}, []string{"a@x.com", "b@y.com"}},
		{"comma separated", []string{"a@x.com,b@y.com"}, []string{"a@x.com", "b@y.com"}},
		{"both, with spaces", []string{"a@x.com, b@y.com", "c@z.com"}, []string{"a@x.com", "b@y.com", "c@z.com"}},
		{"trailing comma drops the empty", []string{"a@x.com,"}, []string{"a@x.com"}},
		{"nothing", nil, nil},
		{"only separators", []string{" , "}, nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, splitDestinations(tt.in))
		})
	}
}

// setupDomain gives a test an account with one verified-irrelevant domain.
func setupDomain(t *testing.T, h *harness) string {
	t.Helper()
	h.registerAccount(t)
	return addDomain(t, h, "example.com")
}

func TestAddrAdd_Alias(t *testing.T) {
	h := newHarness(t)
	setupDomain(t, h)

	code, stdout, stderr := h.run(t, "--output", "json", "addr", "add", "hi@example.com", "--to", "you@gmail.com")
	require.Equal(t, 0, code, stderr)

	var a struct {
		LocalPart    *string  `json:"local_part"`
		Domain       string   `json:"domain"`
		Destinations []string `json:"destinations"`
		Enabled      bool     `json:"enabled"`
	}
	require.NoError(t, json.Unmarshal([]byte(stdout), &a))
	require.NotNil(t, a.LocalPart)
	assert.Equal(t, "hi", *a.LocalPart)
	assert.Equal(t, "example.com", a.Domain)
	assert.Equal(t, []string{"you@gmail.com"}, a.Destinations)
	assert.True(t, a.Enabled)
}

// TestAddrAdd_CatchAll pins the @domain spelling, which is how a catch-all is
// both created and named afterwards.
func TestAddrAdd_CatchAll(t *testing.T) {
	h := newHarness(t)
	setupDomain(t, h)
	addEndpoint(t, h, "prod")

	code, stdout, stderr := h.run(t, "--output", "json", "addr", "add", "@example.com", "--endpoint", "prod")
	require.Equal(t, 0, code, stderr)

	var a struct {
		LocalPart *string `json:"local_part"`
	}
	require.NoError(t, json.Unmarshal([]byte(stdout), &a))
	assert.Nil(t, a.LocalPart, "a catch-all is a null local part")

	// And it can be named back the same way.
	code, stdout, stderr = h.run(t, "addr", "show", "@example.com")
	require.Equal(t, 0, code, stderr)
	assert.Contains(t, stdout, "@example.com")
}

// TestAddrAdd_CatchAllRefusesTo checks the rule locally, before any request:
// a catch-all delivers to endpoints and inboxes only.
func TestAddrAdd_CatchAllRefusesTo(t *testing.T) {
	h := newHarness(t)
	setupDomain(t, h)
	addEndpoint(t, h, "prod")

	code, _, stderr := h.run(t, "addr", "add", "@example.com", "--to", "you@gmail.com", "--endpoint", "prod")
	assert.Equal(t, 2, code)
	assert.Contains(t, stderr, "endpoints and inboxes only")

	code, _, stderr = h.run(t, "addr", "list")
	require.Equal(t, 0, code, stderr)
}

func TestAddrSet_CatchAllRefusesTo(t *testing.T) {
	h := newHarness(t)
	setupDomain(t, h)
	addEndpoint(t, h, "prod")

	code, _, stderr := h.run(t, "addr", "add", "@example.com", "--endpoint", "prod")
	require.Equal(t, 0, code, stderr)

	code, _, stderr = h.run(t, "addr", "set", "@example.com", "--to", "you@gmail.com")
	assert.Equal(t, 2, code)
	assert.Contains(t, stderr, "endpoints and inboxes only")
}

func TestAddrAdd_MultipleDestinations(t *testing.T) {
	h := newHarness(t)
	setupDomain(t, h)

	code, stdout, stderr := h.run(t, "--output", "json", "addr", "add", "hi@example.com",
		"--to", "a@x.com,b@y.com", "--to", "c@z.com")
	require.Equal(t, 0, code, stderr)

	var a struct {
		Destinations []string `json:"destinations"`
	}
	require.NoError(t, json.Unmarshal([]byte(stdout), &a))
	assert.Equal(t, []string{"a@x.com", "b@y.com", "c@z.com"}, a.Destinations)
}

func TestAddrAdd_WithoutADestinationIsAUsageError(t *testing.T) {
	h := newHarness(t)
	setupDomain(t, h)

	code, _, stderr := h.run(t, "addr", "add", "hi@example.com")
	assert.Equal(t, 2, code)
	assert.Contains(t, stderr, "--to")
}

func TestAddrAdd_MalformedArgumentIsAUsageError(t *testing.T) {
	h := newHarness(t)
	setupDomain(t, h)

	code, _, stderr := h.run(t, "addr", "add", "not-an-address", "--to", "you@gmail.com")
	assert.Equal(t, 2, code)
	assert.Contains(t, stderr, "@example.com")
}

func TestAddrAdd_UnknownDomainIsNotFound(t *testing.T) {
	h := newHarness(t)
	setupDomain(t, h)

	code, _, stderr := h.run(t, "addr", "add", "hi@absent.example", "--to", "you@gmail.com")
	assert.Equal(t, 4, code)
	assert.Contains(t, stderr, "no such domain")
}

func TestAddrAdd_DuplicateIsAConflict(t *testing.T) {
	h := newHarness(t)
	setupDomain(t, h)
	code, _, stderr := h.run(t, "addr", "add", "hi@example.com", "--to", "you@gmail.com")
	require.Equal(t, 0, code, stderr)

	code, _, _ = h.run(t, "addr", "add", "hi@example.com", "--to", "other@gmail.com")
	assert.Equal(t, 5, code)
}

func TestAddrList_TextJSONAndEmpty(t *testing.T) {
	h := newHarness(t)
	setupDomain(t, h)

	code, stdout, stderr := h.run(t, "addr", "list")
	require.Equal(t, 0, code)
	assert.Empty(t, strings.TrimSpace(stdout))
	assert.Contains(t, stderr, "No addresses")

	code, stdout, _ = h.run(t, "--output", "json", "addr", "list")
	require.Equal(t, 0, code)
	assert.JSONEq(t, `[]`, stdout)

	code, _, stderr = h.run(t, "addr", "add", "hi@example.com", "--to", "you@gmail.com")
	require.Equal(t, 0, code, stderr)

	code, stdout, stderr = h.run(t, "addr", "list")
	require.Equal(t, 0, code, stderr)
	assert.Contains(t, stdout, "ADDRESS")
	assert.Contains(t, stdout, "hi@example.com")
	assert.Contains(t, stdout, "you@gmail.com")
}

func TestAddrList_FiltersByDomain(t *testing.T) {
	h := newHarness(t)
	setupDomain(t, h)
	addDomain(t, h, "other.example")

	code, _, stderr := h.run(t, "addr", "add", "hi@example.com", "--to", "you@gmail.com")
	require.Equal(t, 0, code, stderr)
	code, _, stderr = h.run(t, "addr", "add", "hey@other.example", "--to", "you@gmail.com")
	require.Equal(t, 0, code, stderr)

	code, stdout, stderr := h.run(t, "--output", "json", "addr", "list", "--domain", "example.com")
	require.Equal(t, 0, code, stderr)
	var as []struct {
		Domain string `json:"domain"`
	}
	require.NoError(t, json.Unmarshal([]byte(stdout), &as))
	require.Len(t, as, 1)
	assert.Equal(t, "example.com", as[0].Domain)
}

func TestAddrShow_AcceptsAnAddressAndAnID(t *testing.T) {
	h := newHarness(t)
	setupDomain(t, h)

	code, stdout, stderr := h.run(t, "--output", "json", "addr", "add", "hi@example.com", "--to", "you@gmail.com")
	require.Equal(t, 0, code, stderr)
	var created struct{ ID string }
	require.NoError(t, json.Unmarshal([]byte(stdout), &created))

	for _, arg := range []string{"hi@example.com", "HI@EXAMPLE.COM", created.ID} {
		t.Run(arg, func(t *testing.T) {
			code, stdout, stderr := h.run(t, "--output", "json", "addr", "show", arg)
			require.Equal(t, 0, code, stderr)
			var a struct{ ID string }
			require.NoError(t, json.Unmarshal([]byte(stdout), &a))
			assert.Equal(t, created.ID, a.ID)
		})
	}
}

// TestAddrSet_PreservesWhatItWasNotAskedToChange is load-bearing: the API's
// PUT replaces the alias wholesale, so a partial edit here would silently
// drop destinations or disable forwarding.
func TestAddrSet_PreservesWhatItWasNotAskedToChange(t *testing.T) {
	h := newHarness(t)
	setupDomain(t, h)
	code, _, stderr := h.run(t, "addr", "add", "hi@example.com", "--to", "a@x.com,b@y.com")
	require.Equal(t, 0, code, stderr)

	// Disabling must not touch the destinations.
	code, stdout, stderr := h.run(t, "--output", "json", "addr", "set", "hi@example.com", "--disable")
	require.Equal(t, 0, code, stderr)
	var a struct {
		Destinations []string `json:"destinations"`
		Enabled      bool     `json:"enabled"`
	}
	require.NoError(t, json.Unmarshal([]byte(stdout), &a))
	assert.False(t, a.Enabled)
	assert.Equal(t, []string{"a@x.com", "b@y.com"}, a.Destinations)

	// Changing destinations must not re-enable it.
	code, stdout, stderr = h.run(t, "--output", "json", "addr", "set", "hi@example.com", "--to", "c@z.com")
	require.Equal(t, 0, code, stderr)
	require.NoError(t, json.Unmarshal([]byte(stdout), &a))
	assert.Equal(t, []string{"c@z.com"}, a.Destinations)
	assert.False(t, a.Enabled, "an edit to the destinations must not silently re-enable the alias")

	code, stdout, stderr = h.run(t, "--output", "json", "addr", "set", "hi@example.com", "--enable")
	require.Equal(t, 0, code, stderr)
	require.NoError(t, json.Unmarshal([]byte(stdout), &a))
	assert.True(t, a.Enabled)
}

// TestAddrSet_ReportsAConflictWhenTheAddressChangedSinceItWasRead: addr set
// reads the address, changes what was named and sends everything else back
// as it read it. Here a destination is removed between that read and that
// write. Disabling the alias must not put the removed destination back: when
// the alias is enabled again, mail would flow to someone taken off it.
func TestAddrSet_ReportsAConflictWhenTheAddressChangedSinceItWasRead(t *testing.T) {
	h := newHarness(t)
	setupDomain(t, h)
	code, stdout, stderr := h.run(t, "--output", "json", "addr", "add", "hi@example.com", "--to", "a@x.com,b@y.com")
	require.Equal(t, 0, code, stderr)
	var created struct {
		ID string `json:"id"`
	}
	require.NoError(t, json.Unmarshal([]byte(stdout), &created))

	var once sync.Once
	apiURL := h.proxy(t, func(_ http.ResponseWriter, r *http.Request) bool {
		if r.Method == http.MethodPut {
			once.Do(func() {
				_, err := h.client(t).UpdateAddress(context.Background(), created.ID, []string{"a@x.com"}, nil, "", true)
				require.NoError(t, err)
			})
		}
		return false
	})

	code, stdout, stderr = h.run(t, "--api-url", apiURL, "addr", "set", "hi@example.com", "--disable")
	assert.Equal(t, 5, code, "stdout: %s\nstderr: %s", stdout, stderr)
	assert.Empty(t, stdout)
	assert.Contains(t, stderr, "changed since it was read")

	code, stdout, stderr = h.run(t, "--output", "json", "addr", "show", "hi@example.com")
	require.Equal(t, 0, code, stderr)
	var a struct {
		Destinations []string `json:"destinations"`
		Enabled      bool     `json:"enabled"`
	}
	require.NoError(t, json.Unmarshal([]byte(stdout), &a))
	assert.Equal(t, []string{"a@x.com"}, a.Destinations, "the removed destination must stay removed")
	assert.True(t, a.Enabled, "the refused edit must leave nothing behind")

	// Run again, now from the current state: disabled, and still one destination.
	code, stdout, stderr = h.run(t, "--output", "json", "addr", "set", "hi@example.com", "--disable")
	require.Equal(t, 0, code, stderr)
	require.NoError(t, json.Unmarshal([]byte(stdout), &a))
	assert.False(t, a.Enabled)
	assert.Equal(t, []string{"a@x.com"}, a.Destinations)
}

func TestAddrSet_ContradictoryFlagsAreAUsageError(t *testing.T) {
	h := newHarness(t)
	setupDomain(t, h)
	code, _, stderr := h.run(t, "addr", "add", "hi@example.com", "--to", "a@x.com")
	require.Equal(t, 0, code, stderr)

	code, _, stderr = h.run(t, "addr", "set", "hi@example.com", "--enable", "--disable")
	assert.Equal(t, 2, code)
	assert.Contains(t, stderr, "--enable")
}

func TestAddrSet_WithNothingToChangeIsAUsageError(t *testing.T) {
	h := newHarness(t)
	setupDomain(t, h)
	code, _, stderr := h.run(t, "addr", "add", "hi@example.com", "--to", "a@x.com")
	require.Equal(t, 0, code, stderr)

	code, _, stderr = h.run(t, "addr", "set", "hi@example.com")
	assert.Equal(t, 2, code)
	assert.Contains(t, stderr, "nothing to change")
}

func TestAddrRm_NeedsForceWithoutATerminal(t *testing.T) {
	h := newHarness(t)
	setupDomain(t, h)
	code, _, stderr := h.run(t, "addr", "add", "hi@example.com", "--to", "a@x.com")
	require.Equal(t, 0, code, stderr)

	code, _, stderr = h.run(t, "addr", "rm", "hi@example.com")
	assert.Equal(t, 2, code)
	assert.Contains(t, stderr, "--force")

	code, _, stderr = h.run(t, "addr", "rm", "hi@example.com", "--force")
	require.Equal(t, 0, code, stderr)

	code, _, _ = h.run(t, "addr", "show", "hi@example.com")
	assert.Equal(t, 4, code)
}

// TestAddrLifecycle walks the path a new operator actually takes.
func TestAddrLifecycle(t *testing.T) {
	h := newHarness(t)
	h.registerAccount(t)
	addDomain(t, h, "example.com")

	code, _, stderr := h.run(t, "domain", "verify", "example.com")
	require.Equal(t, 0, code, stderr)

	code, _, stderr = h.run(t, "addr", "add", "hi@example.com", "--to", "you@gmail.com")
	require.Equal(t, 0, code, stderr)

	code, stdout, stderr := h.run(t, "addr", "list")
	require.Equal(t, 0, code, stderr)
	assert.Contains(t, stdout, "hi@example.com")

	code, _, stderr = h.run(t, "addr", "rm", "hi@example.com", "--force")
	require.Equal(t, 0, code, stderr)

	code, _, stderr = h.run(t, "domain", "rm", "example.com", "--force")
	require.Equal(t, 0, code, stderr)
}

// addrInboxID runs an addr command in JSON mode and returns the inbox_id of
// the address it printed.
func addrInboxID(t *testing.T, h *harness, args ...string) *string {
	t.Helper()
	code, stdout, stderr := h.run(t, append([]string{"--output", "json", "addr"}, args...)...)
	require.Equal(t, 0, code, stderr)
	var a struct {
		InboxID *string `json:"inbox_id"`
	}
	require.NoError(t, json.Unmarshal([]byte(stdout), &a))
	return a.InboxID
}

func TestAddrAdd_ACatchAllWithAnInbox(t *testing.T) {
	h := newHarness(t)
	setupDomain(t, h)
	box := addInbox(t, h, "main")

	id := addrInboxID(t, h, "add", "@example.com", "--inbox", "main")
	require.NotNil(t, id)
	assert.Equal(t, box.ID, *id)

	// By id, and in text mode the inbox is shown by name.
	code, stdout, stderr := h.run(t, "addr", "add", "hi@example.com", "--inbox", box.ID)
	require.Equal(t, 0, code, stderr)
	assert.Regexp(t, `inbox:\s+main`, stdout)
}

func TestAddrAdd_ACatchAllStillRefusesTo(t *testing.T) {
	h := newHarness(t)
	setupDomain(t, h)
	addInbox(t, h, "main")

	code, _, stderr := h.run(t, "addr", "add", "@example.com", "--to", "you@gmail.com", "--inbox", "main")
	assert.Equal(t, 2, code)
	assert.Contains(t, stderr, "endpoints and inboxes only")
}

func TestAddrAdd_NeedsSomewhereToGoNamesTheInbox(t *testing.T) {
	h := newHarness(t)
	setupDomain(t, h)

	code, _, stderr := h.run(t, "addr", "add", "hi@example.com")
	assert.Equal(t, 2, code)
	assert.Contains(t, stderr, "--inbox")

	code, _, stderr = h.run(t, "addr", "add", "hi@example.com", "--to", "a@x.com", "--inbox", "")
	assert.Equal(t, 2, code, stderr)

	code, _, stderr = h.run(t, "addr", "add", "hi@example.com", "--inbox", "nope")
	assert.Equal(t, 4, code, stderr)
}

func TestAddrSet_InboxAndNoInbox(t *testing.T) {
	h := newHarness(t)
	setupDomain(t, h)
	box := addInbox(t, h, "main")
	code, _, stderr := h.run(t, "addr", "add", "hi@example.com", "--to", "a@x.com")
	require.Equal(t, 0, code, stderr)

	id := addrInboxID(t, h, "set", "hi@example.com", "--inbox", "main")
	require.NotNil(t, id)
	assert.Equal(t, box.ID, *id)

	id = addrInboxID(t, h, "set", "hi@example.com", "--to", "b@y.com")
	require.NotNil(t, id, "--to alone must keep the inbox")
	assert.Equal(t, box.ID, *id)

	assert.Nil(t, addrInboxID(t, h, "set", "hi@example.com", "--no-inbox"))

	code, _, stderr = h.run(t, "addr", "set", "hi@example.com", "--inbox", "main", "--no-inbox")
	assert.Equal(t, 2, code)
	assert.Contains(t, stderr, "--no-inbox")

	code, _, stderr = h.run(t, "addr", "set", "hi@example.com", "--inbox", "")
	assert.Equal(t, 2, code, stderr)

	code, stdout, stderr := h.run(t, "addr", "set", "hi@example.com", "--inbox", "main")
	require.Equal(t, 0, code, stderr)
	assert.Regexp(t, `inbox:\s+main`, stdout)
}

// The API's PUT replaces the alias wholesale, so sending no inbox detaches it.
func TestAddrSet_DisableKeepsTheInbox(t *testing.T) {
	h := newHarness(t)
	setupDomain(t, h)
	box := addInbox(t, h, "main")
	code, _, stderr := h.run(t, "addr", "add", "@example.com", "--inbox", "main")
	require.Equal(t, 0, code, stderr)

	id := addrInboxID(t, h, "set", "@example.com", "--disable")
	require.NotNil(t, id)
	assert.Equal(t, box.ID, *id)
}

func TestAddrList_ShowsTheInboxName(t *testing.T) {
	h := newHarness(t)
	setupDomain(t, h)
	addInbox(t, h, "signups")
	code, _, stderr := h.run(t, "addr", "add", "hi@example.com", "--inbox", "signups")
	require.Equal(t, 0, code, stderr)

	code, stdout, stderr := h.run(t, "addr", "list")
	require.Equal(t, 0, code, stderr)
	assert.Contains(t, stdout, "INBOX")
	assert.Contains(t, stdout, "signups")

	code, stdout, stderr = h.run(t, "addr", "show", "hi@example.com")
	require.Equal(t, 0, code, stderr)
	assert.Regexp(t, `inbox:\s+signups`, stdout)
}
