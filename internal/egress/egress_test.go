package egress_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/mailvault/mailvault/internal/egress"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func strictGuard(t *testing.T) *egress.Guard {
	t.Helper()
	g, err := egress.New(egress.Config{
		DenyCIDRs: []string{"100.64.0.0/10", "fc00::/7"},
		Timeout:   2 * time.Second,
	})
	require.NoError(t, err)
	return g
}

func TestCheckURL_RejectsNonHTTPSByDefault(t *testing.T) {
	g := strictGuard(t)
	for _, u := range []string{
		"http://example.com/hook",
		"ftp://example.com/hook",
		"file:///etc/passwd",
		"gopher://example.com/",
		"//example.com/hook",
	} {
		assert.ErrorIs(t, g.CheckURL(context.Background(), u), egress.ErrScheme, "url %q", u)
	}
}

func TestCheckURL_AllowsHTTPOnlyWhenConfigured(t *testing.T) {
	g, err := egress.New(egress.Config{AllowInsecure: true, AllowPrivate: true, Timeout: time.Second})
	require.NoError(t, err)
	assert.NoError(t, g.CheckURL(context.Background(), "http://127.0.0.1:1/hook"))
}

func TestCheckURL_RejectsAddressesThatMustNeverBeReached(t *testing.T) {
	g := strictGuard(t)
	// Literal addresses, so the test does not depend on any resolver.
	for name, u := range map[string]string{
		"loopback":           "https://127.0.0.1/hook",
		"loopback alt":       "https://127.0.0.2/hook",
		"loopback v6":        "https://[::1]/hook",
		"private 10":         "https://10.0.0.5/hook",
		"private 192.168":    "https://192.168.1.1/hook",
		"private 172.20":     "https://172.20.3.4/hook",
		"link-local":         "https://169.254.169.254/hook",
		"link-local v6":      "https://[fe80::1]/hook",
		"unspecified":        "https://0.0.0.0/hook",
		"cgnat (deny cidr)":  "https://100.100.1.1/hook",
		"ula v6 (deny cidr)": "https://[fd00::1]/hook",
		"multicast":          "https://224.0.0.1/hook",
		// Reserved space none of net's named predicates covers.
		// IsUnspecified matches only the exact address 0.0.0.0, so the rest
		// of "this network" used to pass; so did the reserved and
		// IETF-protocol blocks. !IsGlobalUnicast is what closes the class.
		"this network (0/8)":      "https://0.1.2.3/hook",
		"reserved (240/4)":        "https://240.0.0.1/hook",
		"ietf protocol (192.0.0)": "https://192.0.0.8/hook",
	} {
		assert.ErrorIs(t, g.CheckURL(context.Background(), u), egress.ErrBlockedAddress, "case %q", name)
	}
}

func TestCheckURL_RejectsAMissingHost(t *testing.T) {
	g := strictGuard(t)
	err := g.CheckURL(context.Background(), "https:///hook")
	require.Error(t, err)
	assert.ErrorContains(t, err, "url has no host")
}

func TestClient_DialIsScreenedEvenWhenCheckURLPassed(t *testing.T) {
	// The rebinding case. CheckURL is not the defence — the Control hook on
	// the dialer is, because it runs against the address the socket actually
	// connects to. Here we skip CheckURL entirely and go straight to the
	// client with a loopback target: it must still be refused.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	g := strictGuard(t)
	req, err := http.NewRequest(http.MethodPost, srv.URL, nil)
	require.NoError(t, err)

	resp, err := g.Client().Do(req)
	require.Error(t, err)
	if resp != nil {
		_ = resp.Body.Close()
	}
	assert.ErrorIs(t, err, egress.ErrBlockedAddress)
}

func TestClient_ReachesAPermittedHostWhenPrivateIsAllowed(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	defer srv.Close()

	g, err := egress.New(egress.Config{AllowInsecure: true, AllowPrivate: true, Timeout: 2 * time.Second})
	require.NoError(t, err)

	req, err := http.NewRequest(http.MethodPost, srv.URL, nil)
	require.NoError(t, err)
	resp, err := g.Client().Do(req)
	require.NoError(t, err)
	defer func() { _ = resp.Body.Close() }()
	assert.Equal(t, http.StatusNoContent, resp.StatusCode)
}

func TestClient_RefusesToFollowRedirects(t *testing.T) {
	// The classic bypass: pass the egress check with a public URL, then
	// redirect to the metadata service.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://169.254.169.254/latest/meta-data/", http.StatusFound)
	}))
	defer srv.Close()

	g, err := egress.New(egress.Config{AllowInsecure: true, AllowPrivate: true, Timeout: 2 * time.Second})
	require.NoError(t, err)

	req, err := http.NewRequest(http.MethodPost, srv.URL, nil)
	require.NoError(t, err)
	resp, err := g.Client().Do(req)
	require.Error(t, err)
	if resp != nil {
		_ = resp.Body.Close()
	}
	assert.ErrorIs(t, err, egress.ErrRedirect)
}

func TestNew_RejectsAnUnparseableDenyCIDR(t *testing.T) {
	_, err := egress.New(egress.Config{DenyCIDRs: []string{"not-a-cidr"}})
	assert.Error(t, err)
}
