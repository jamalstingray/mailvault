package daemon

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/mailvault/mailvault/app/api"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// getMTASTSPolicy performs the fetch an MTA-STS-aware sender makes (RFC 8461
// §3.3) against h and returns the recorded response.
func getMTASTSPolicy(h http.Handler) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodGet, "/.well-known/mta-sts.txt", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func TestMTASTSPolicyIsServedWhenAnMXIsConfigured(t *testing.T) {
	cfg := Config{MTASTSMX: "mx.example.test", MTASTSMode: "enforce", MTASTSMaxAge: 604800}

	rec := getMTASTSPolicy(newRouter(cfg, api.Services{}, nil, discardLogger()))

	require.Equal(t, http.StatusOK, rec.Code)
	// RFC 8461 §3.3: senders validate the media type, and the policy grammar
	// (§3.2) terminates every line with CRLF or LF. Gmail publishes CRLF, so
	// this matches the most widely deployed reference exactly.
	assert.Equal(t, "text/plain", rec.Header().Get("Content-Type"))
	assert.Equal(t, "nosniff", rec.Header().Get("X-Content-Type-Options"))
	assert.Equal(t, "version: STSv1\r\nmode: enforce\r\nmx: mx.example.test\r\nmax_age: 604800\r\n", rec.Body.String())
}

func TestMTASTSPolicyListsEveryMXInOrderAndNormalisesThem(t *testing.T) {
	// A comma-separated list, mixed case and a trailing root dot, plus a
	// wildcard pattern (RFC 8461 §3.2 allows "*.example.com"). Mode is left
	// empty the way a Config built in code leaves it, and must render as the
	// shipped default rather than as an empty, unparseable "mode: " line.
	cfg := Config{MTASTSMX: "MX1.Example.TEST., *.Backup.Example.TEST", MTASTSMaxAge: 86400}

	rec := getMTASTSPolicy(newRouter(cfg, api.Services{}, nil, discardLogger()))

	require.Equal(t, http.StatusOK, rec.Code)
	assert.Equal(t, "version: STSv1\r\nmode: testing\r\nmx: mx1.example.test\r\nmx: *.backup.example.test\r\nmax_age: 86400\r\n", rec.Body.String())
}

func TestMTASTSPolicyIsUnmountedWhenNoMXIsConfigured(t *testing.T) {
	// No MX means this deployment publishes no policy, and the path must be
	// absent rather than serve a document naming no MX — which a sender in
	// enforce mode would read as "deliver to nobody".
	rec := getMTASTSPolicy(newRouter(Config{}, api.Services{}, nil, discardLogger()))

	assert.Equal(t, http.StatusNotFound, rec.Code)
}

func TestMTASTSPolicyIsNotServedByTheSMTPRole(t *testing.T) {
	// The smtp role sits on the internet with no HTTPS in front of it, and a
	// policy is only meaningful fetched over a certificate-validated HTTPS
	// host. Its HTTP surface stays /healthz and nothing else.
	rec := getMTASTSPolicy(healthOnlyHandler())

	assert.Equal(t, http.StatusNotFound, rec.Code)
}

func TestConfigLoadDefaultsMTASTSToTestingForOneDayWithNoMX(t *testing.T) {
	var cfg Config
	require.NoError(t, cfg.Load("TESTMV"))

	assert.Empty(t, cfg.MTASTSMX, "publishing a policy must be an explicit choice")
	assert.Equal(t, "testing", cfg.MTASTSMode)
	assert.Equal(t, 86400, cfg.MTASTSMaxAge)
}

func TestValidateRejectsAnUnknownMTASTSMode(t *testing.T) {
	// "enforced" is the natural typo, and a sender reading an unknown mode
	// treats the whole policy as invalid (RFC 8461 §3.2) — silently undoing
	// the protection the operator believes is on.
	cfg := validConfig()
	cfg.MTASTSMode = "enforced"

	err := cfg.Validate()

	require.Error(t, err)
	assert.Contains(t, err.Error(), "MTA_STS_MODE")
}

func TestValidateAcceptsEveryMTASTSModeAndEmptyAsTesting(t *testing.T) {
	for _, mode := range []string{"", "enforce", "testing", "none"} {
		cfg := validConfig()
		cfg.MTASTSMode = mode
		assert.NoError(t, cfg.Validate(), "mode %q", mode)
	}
}

func TestValidateRejectsMTASTSMaxAgeOutOfRange(t *testing.T) {
	// RFC 8461 §3.2: a non-negative integer no larger than 31557600.
	for _, age := range []int{-1, 31557601} {
		cfg := validConfig()
		cfg.MTASTSMaxAge = age

		err := cfg.Validate()

		require.Error(t, err, "age %d", age)
		assert.Contains(t, err.Error(), "MTA_STS_MAX_AGE", "age %d", age)
	}
}

func TestValidateAcceptsMTASTSMaxAgeAtTheBoundaries(t *testing.T) {
	for _, age := range []int{0, 86400, 31557600} {
		cfg := validConfig()
		cfg.MTASTSMaxAge = age
		assert.NoError(t, cfg.Validate(), "age %d", age)
	}
}

func TestValidateRejectsAnMTASTSMXThatIsNotAHostnamePattern(t *testing.T) {
	// The value is rendered verbatim into a text document other mail servers
	// parse, so anything that is not a hostname pattern is rejected at
	// startup: an embedded line break would inject policy lines, a space or
	// underscore can never match a certificate, and a bare wildcard would
	// match every MX on the internet.
	for _, mx := range []string{
		"mx.example.test\r\nmode: none",
		"mx.example.test\nmx: attacker.test",
		"mx example.test",
		"under_score.example.test",
		"*",
		"*.",
		"mx.example.test,*",
	} {
		cfg := validConfig()
		cfg.MTASTSMX = mx

		err := cfg.Validate()

		require.Error(t, err, "mx %q", mx)
		assert.Contains(t, err.Error(), "MTA_STS_MX", "mx %q", mx)
	}
}

func TestValidateAcceptsPlainAndWildcardMTASTSMXPatterns(t *testing.T) {
	for _, mx := range []string{
		"mx.example.test",
		"*.example.test",
		"MX.Example.TEST.",
		"mx1.example.test, mx2.example.test",
		"mx.example.test,",
	} {
		cfg := validConfig()
		cfg.MTASTSMX = mx
		assert.NoError(t, cfg.Validate(), "mx %q", mx)
	}
}

// TestConfig_MXHost covers the hostname the API advertises as this
// deployment's MX. It is derived from MTA_STS_MX because that list already
// means "the hosts mail for this deployment arrives at" — the same thing an
// MX record names — so a deployment that publishes an MTA-STS policy has
// already answered the question.
func TestConfig_MXHost(t *testing.T) {
	tests := []struct {
		name string
		mx   string
		want string
	}{
		{"single host", "mx.example.com", "mx.example.com"},
		{"normalised", "MX.Example.COM", "mx.example.com"},
		{"first of several", "mx1.example.com,mx2.example.com", "mx1.example.com"},
		{
			// A wildcard is a legal MTA-STS pattern but not a name an MX
			// record can point at, so it is skipped rather than advertised.
			name: "wildcard skipped in favour of a real host",
			mx:   "*.backup.example.com,mx.example.com",
			want: "mx.example.com",
		},
		{"only a wildcard yields nothing", "*.backup.example.com", ""},
		{"unset yields nothing", "", ""},
		{"invalid yields nothing rather than a guess", "not a host", ""},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := Config{MTASTSMX: tt.mx}
			assert.Equal(t, tt.want, c.mxHost())
		})
	}
}
