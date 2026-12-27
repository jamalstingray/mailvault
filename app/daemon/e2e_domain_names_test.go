package daemon

import (
	"encoding/json"
	"testing"

	"github.com/mailvault/mailvault/internal/testpg"
	"github.com/mailvault/mailvault/pkg/mailvault"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestEndToEnd_AnInternationalDomainIsOneDomainInEverySpelling is a domain
// whose name is not ASCII, through the real daemon: Postgres, DNS over the
// wire, the API through the CLI and through the Go client, and SMTP.
//
// The server stores bücher.test as xn--bcher-kva.test. `domain add
// bücher.test` worked and `domain show bücher.test` then exited 4, because
// the client compared the name it was given with the name stored. Every
// spelling of the name has to reach the one domain, in every command that
// takes a name, and a name that only looks like it has to reach nothing.
func TestEndToEnd_AnInternationalDomainIsOneDomainInEverySpelling(t *testing.T) {
	if testing.Short() {
		t.Skip("requires docker")
	}
	const (
		unicode = "bücher.test"
		stored  = "xn--bcher-kva.test"
	)
	spellings := []string{unicode, "BÜCHER.TEST", " Bücher.Test. ", "bu\u0308cher.test", stored, "XN--BCHER-KVA.TEST."}

	dns := startTXTServer(t)
	_, dsn := testpg.Start(t)
	cfg := migrationConfig(dsn)
	cfg.VerifyDNSResolver = dns.addr()
	d, _ := startDaemon(t, cfg)
	apiURL := "http://" + d.httpLn.Addr().String()
	smtpAddr := d.smtpLn.Addr().String()
	newCLIConfigDir(t)

	anon, err := mailvault.New(apiURL)
	require.NoError(t, err)
	_, key, err := anon.Register(t.Context(), "owner@elsewhere.test", "")
	require.NoError(t, err)
	client, err := mailvault.New(apiURL, mailvault.WithAPIKey(key))
	require.NoError(t, err)
	run := func(args ...string) (int, string, string) {
		return runCLI(append([]string{"--api-url", apiURL, "--api-key", key, "--output", "json"}, args...)...)
	}
	idOf := func(stdout string) string {
		var out struct{ ID string }
		require.NoError(t, json.Unmarshal([]byte(stdout), &out), "%s", stdout)
		return out.ID
	}

	// Added under its Unicode name, with a lookalike beside it.
	code, stdout, stderr := run("domain", "add", unicode)
	require.Equal(t, 0, code, stderr)
	var added struct {
		ID, Domain string
		DNS        struct {
			TXTName  string `json:"txt_name"`
			TXTValue string `json:"txt_value"`
		}
	}
	require.NoError(t, json.Unmarshal([]byte(stdout), &added))
	require.Equal(t, stored, added.Domain)
	code, stdout, stderr = run("domain", "add", "bucher.test")
	require.Equal(t, 0, code, stderr)
	lookalike := idOf(stdout)

	// Found, by the CLI and by the client, however the name is written.
	for _, name := range spellings {
		code, stdout, stderr = run("domain", "show", name)
		require.Equal(t, 0, code, "domain show %q: %s", name, stderr)
		assert.Equal(t, added.ID, idOf(stdout), name)

		found, ok, err := client.FindDomain(t.Context(), name)
		require.NoError(t, err, name)
		require.True(t, ok, name)
		assert.Equal(t, added.ID, found.ID, name)
	}
	for _, name := range []string{"buecher.test", "bücher.example", "www.bücher.test"} {
		code, _, _ = run("domain", "show", name)
		assert.Equal(t, 4, code, "%q is another name, and nobody has claimed it", name)
	}
	code, stdout, stderr = run("domain", "show", "Bucher.test")
	require.Equal(t, 0, code, stderr)
	assert.Equal(t, lookalike, idOf(stdout), "the lookalike is its own domain")

	// Adding it again under another spelling is a conflict, not a second domain.
	code, _, _ = run("domain", "add", stored)
	assert.Equal(t, 5, code)

	// Verified by one spelling, given an address by another, and mail for
	// the stored name is accepted.
	dns.publish(added.DNS.TXTName, added.DNS.TXTValue)
	code, stdout, stderr = run("domain", "verify", "BÜCHER.test")
	require.Equal(t, 0, code, stderr)
	assert.Equal(t, added.ID, idOf(stdout))
	code, stdout, stderr = run("addr", "add", "hi@Bücher.test", "--to", "me@elsewhere.test")
	require.Equal(t, 0, code, stderr)
	address := idOf(stdout)
	for _, name := range []string{"hi@bücher.test", "hi@" + stored, "HI@BÜCHER.TEST"} {
		code, stdout, stderr = run("addr", "show", name)
		require.Equal(t, 0, code, "addr show %q: %s", name, stderr)
		assert.Equal(t, address, idOf(stdout), name)
	}
	require.NoError(t, rcpt(t, smtpAddr, "hi@"+stored))
	require.Error(t, rcpt(t, smtpAddr, "hi@bucher.test"), "the lookalike has no such address")

	// Removed by name: that domain, and not the one that looks like it.
	code, _, stderr = run("domain", "rm", unicode, "--force")
	require.Equal(t, 0, code, stderr)
	left, err := client.ListDomains(t.Context())
	require.NoError(t, err)
	require.Len(t, left, 1)
	assert.Equal(t, lookalike, left[0].ID)
}
