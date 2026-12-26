package daemon

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/mailvault/mailvault/app/api"
	"github.com/mailvault/mailvault/gateways/repository/pg"
	resolverapi "github.com/mailvault/mailvault/gateways/resolver/api"
	"github.com/mailvault/mailvault/internal/testpg"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// --- ROLE, so one binary is the API or the SMTP pod ---

// TestRoleHelpersSelectTheHalvesEachRoleServes pins the two predicates every
// branch in build and Validate is written against. The empty string is
// deliberately "all": conf fills ROLE's default before anything else runs, so
// a Config that reached this code with an empty Role was built by hand — a
// test, or a future caller — and must get the single-process behaviour that
// predates roles, not a daemon that serves neither half.
func TestRoleHelpersSelectTheHalvesEachRoleServes(t *testing.T) {
	for _, tc := range []struct {
		role      string
		api, smtp bool
	}{
		{"", true, true},
		{roleAll, true, true},
		{roleAPI, true, false},
		{roleSMTP, false, true},
	} {
		cfg := Config{Role: tc.role}
		assert.Equal(t, tc.api, cfg.roleServesAPI(), "roleServesAPI for %q", tc.role)
		assert.Equal(t, tc.smtp, cfg.roleServesSMTP(), "roleServesSMTP for %q", tc.role)
	}
}

func TestValidateRejectsUnknownRole(t *testing.T) {
	cfg := validConfig()
	cfg.Role = "worker"

	err := cfg.Validate()

	require.Error(t, err)
	assert.Contains(t, err.Error(), "ROLE")
}

func TestValidateAcceptsEachRole(t *testing.T) {
	for _, role := range []string{"", roleAll, roleAPI, roleSMTP} {
		cfg := validConfig()
		cfg.Role = role
		// Required by the smtp role only; inert in the other two, which
		// resolve recipients in-process.
		cfg.APIURL = "http://mailvault-api.example.internal:8888"

		assert.NoError(t, cfg.Validate(), "role %q", role)
	}
}

func TestValidateRejectsShortInternalToken(t *testing.T) {
	// 32 characters is the floor for the shared secret that stands between
	// the internal resolve endpoint and anyone who can reach the API's port.
	cfg := validConfig()
	cfg.InternalToken = strings.Repeat("x", 31)

	err := cfg.Validate()

	require.Error(t, err)
	assert.Contains(t, err.Error(), "INTERNAL_TOKEN")
}

func TestValidateAcceptsA32CharInternalToken(t *testing.T) {
	cfg := validConfig()
	cfg.InternalToken = strings.Repeat("x", 32)
	assert.NoError(t, cfg.Validate())
}

// TestValidateRejectsAnInternalTokenContainingWhitespace guards a failure
// with no visible symptom: app/api's bearer parser refuses any token
// containing a space or a tab (bearerToken, middleware.go), so a token with
// one in it makes every single resolve call 401 — which app/smtpd maps to a
// 451 tempfail. The daemon would start, bind, report healthy, and defer all
// inbound mail forever, with the operator's own token in the environment
// looking exactly right.
func TestValidateRejectsAnInternalTokenContainingWhitespace(t *testing.T) {
	for _, tok := range []string{
		strings.Repeat("x", 16) + " " + strings.Repeat("y", 16),
		strings.Repeat("x", 16) + "\t" + strings.Repeat("y", 16),
		" " + strings.Repeat("x", 32),
		strings.Repeat("x", 32) + "\n",
	} {
		cfg := validConfig()
		cfg.InternalToken = tok

		err := cfg.Validate()

		require.Error(t, err, "token %q", tok)
		assert.Contains(t, err.Error(), "INTERNAL_TOKEN")
	}
}

func TestValidateRejectsMissingInternalTokenForAPIRole(t *testing.T) {
	// A split deployment's API half exists to answer the SMTP half, and
	// /internal/v1/* is mounted only when the token is set — without one the
	// api role serves a public API and nothing the smtp pod can call.
	cfg := validConfig()
	cfg.Role = roleAPI
	cfg.InternalToken = ""

	err := cfg.Validate()

	require.Error(t, err)
	assert.Contains(t, err.Error(), "INTERNAL_TOKEN")
}

func TestValidateRejectsMissingInternalTokenForSMTPRole(t *testing.T) {
	cfg := validConfig()
	cfg.Role = roleSMTP
	cfg.APIURL = "http://api.internal:8888"
	cfg.InternalToken = ""

	err := cfg.Validate()

	require.Error(t, err)
	assert.Contains(t, err.Error(), "INTERNAL_TOKEN")
}

func TestValidateAcceptsMissingInternalTokenForAllRole(t *testing.T) {
	// The single-process deployment resolves recipients in-process and never
	// makes the HTTP hop, so requiring a token there would break every
	// existing single-binary install for nothing.
	cfg := validConfig()
	cfg.Role = roleAll
	cfg.InternalToken = ""

	assert.NoError(t, cfg.Validate())
}

func TestValidateRejectsMissingOrRelativeAPIURLForSMTPRole(t *testing.T) {
	// resolverapi.New rejects each of these itself, but only once build has
	// already opened listeners' worth of work; and an SMTP role that cannot
	// reach the API tempfails every message.
	for _, u := range []string{"", "/internal/v1/resolve", "api.internal:8888", "ftp://api.internal", "http://"} {
		cfg := validConfig()
		cfg.Role = roleSMTP
		cfg.APIURL = u

		err := cfg.Validate()

		require.Error(t, err, "API_URL %q", u)
		assert.Contains(t, err.Error(), "API_URL")
	}
}

func TestValidateAcceptsAbsoluteAPIURL(t *testing.T) {
	for _, u := range []string{
		"http://mailvault-api.example.internal:8888",
		"https://api.example.test",
	} {
		cfg := validConfig()
		cfg.Role = roleSMTP
		cfg.APIURL = u

		assert.NoError(t, cfg.Validate(), u)
	}
}

func TestValidateAcceptsAnEmptyAPIURLForRolesThatDoNotResolveOverHTTP(t *testing.T) {
	for _, role := range []string{roleAll, roleAPI} {
		cfg := validConfig()
		cfg.Role = role
		cfg.APIURL = ""

		assert.NoError(t, cfg.Validate(), role)
	}
}

func TestValidateRejectsResolveTimeoutNotBelowOpTimeout(t *testing.T) {
	// The SMTP session bounds Resolve with SMTP_OP_TIMEOUT, so any client
	// timeout at or above it is dead time the session never waits out: the
	// operator's configured resolve budget silently does not exist.
	for _, d := range []time.Duration{0, -time.Second, 10 * time.Second, 30 * time.Second} {
		cfg := validConfig()
		cfg.Role = roleSMTP
		cfg.APIURL = "http://api.internal:8888"
		cfg.SMTPOpTimeout = 10 * time.Second
		cfg.ResolveTimeout = d

		err := cfg.Validate()

		require.Error(t, err, "ResolveTimeout %s", d)
		assert.Contains(t, err.Error(), "RESOLVE_TIMEOUT")
	}
}

func TestValidateAcceptsResolveTimeoutBelowOpTimeout(t *testing.T) {
	cfg := validConfig()
	cfg.Role = roleSMTP
	cfg.APIURL = "http://api.internal:8888"
	cfg.SMTPOpTimeout = 10 * time.Second
	cfg.ResolveTimeout = 5 * time.Second

	assert.NoError(t, cfg.Validate())
}

// TestValidateAcceptsResolveTimeoutNotBelowOpTimeoutForAllRole pins the
// scope of the ordering guard: the all role resolves recipients in-process
// through pgForward and never constructs a resolverapi.Client, so
// RESOLVE_TIMEOUT has no effect on it. If this configuration tripped the
// same ordering guard as the smtp role, a single-process operator who tuned
// SMTP_OP_TIMEOUT down could hit a startup failure over a setting that does
// nothing for them.
func TestValidateAcceptsResolveTimeoutNotBelowOpTimeoutForAllRole(t *testing.T) {
	cfg := validConfig()
	cfg.Role = roleAll
	cfg.SMTPOpTimeout = 10 * time.Second
	cfg.ResolveTimeout = 30 * time.Second

	assert.NoError(t, cfg.Validate())
}

// TestValidateRejectsNonPositiveResolveTimeoutForAllRole proves that scoping
// the ordering check to the smtp role leaves the positivity check exactly
// where it is: under roleServesSMTP(), which includes all. A
// non-positive RESOLVE_TIMEOUT is nonsensical regardless of whether the
// active role ever reads it for ordering against SMTP_OP_TIMEOUT.
func TestValidateRejectsNonPositiveResolveTimeoutForAllRole(t *testing.T) {
	for _, d := range []time.Duration{0, -time.Second} {
		cfg := validConfig()
		cfg.Role = roleAll
		cfg.ResolveTimeout = d

		err := cfg.Validate()

		require.Error(t, err, "ResolveTimeout %s", d)
		assert.Contains(t, err.Error(), "RESOLVE_TIMEOUT")
	}
}

func TestValidateRejectsRequireTLSWithTLSModeOffInProduction(t *testing.T) {
	// You cannot require what you do not offer, and a production deployment
	// must not silently fall back to accepting plaintext because the two
	// settings contradict each other.
	for _, role := range []string{roleAll, roleSMTP} {
		cfg := validConfig()
		cfg.Role = role
		cfg.APIURL = "http://api.internal:8888"
		cfg.Environment = "production"
		cfg.SMTPTLSMode = "off"
		cfg.SMTPRequireTLS = true

		err := cfg.Validate()

		require.Error(t, err, "role %s", role)
		assert.Contains(t, err.Error(), "SMTP_REQUIRE_TLS")
		assert.Contains(t, err.Error(), "SMTP_TLS_MODE")
	}
}

func TestValidateAcceptsRequireTLSWithTLSModeOffInDevelopment(t *testing.T) {
	// The shipped defaults are exactly this combination (SMTP_REQUIRE_TLS
	// true, SMTP_TLS_MODE off), so `go run ./cmd/mailvaultd` with nothing
	// configured has to start. It warns instead, and smtpConfig projects
	// RequireTLS false so enforcement is inert.
	cfg := validConfig()
	cfg.Environment = "development"
	cfg.SMTPTLSMode = "off"
	cfg.SMTPRequireTLS = true

	assert.NoError(t, cfg.Validate())
}

func TestValidateAcceptsRequireTLSWithTLSModeOffForAPIRole(t *testing.T) {
	// The api role never binds an SMTP port, so neither setting reaches
	// anything: rejecting the combination there would fail a deployment over
	// two values it does not read.
	cfg := validConfig()
	cfg.Role = roleAPI
	cfg.Environment = "production"
	cfg.SMTPTLSMode = "off"
	cfg.SMTPRequireTLS = true

	assert.NoError(t, cfg.Validate())
}

func TestValidateDoesNotRequireRelayAddressForAPIRole(t *testing.T) {
	// Same argument: the api role forwards nothing, so it needs no smart
	// host. Only the halves that serve SMTP do.
	cfg := validConfig()
	cfg.Role = roleAPI
	cfg.Environment = "production"
	cfg.RelayAddress = ""

	assert.NoError(t, cfg.Validate())
}

func TestValidateRejectsAnEmptyDatabaseURLWhenTheRoleServesTheAPI(t *testing.T) {
	for _, role := range []string{roleAll, roleAPI} {
		cfg := validConfig()
		cfg.Role = role
		cfg.DatabaseURL = ""

		err := cfg.Validate()

		require.Error(t, err, "role %s", role)
		assert.Contains(t, err.Error(), "DATABASE_URL")
	}
}

func TestValidateAcceptsAnEmptyDatabaseURLForTheSMTPRole(t *testing.T) {
	// The whole point of the split: the internet-facing SMTP pod holds no
	// database credentials at all.
	cfg := validConfig()
	cfg.Role = roleSMTP
	cfg.APIURL = "http://api.internal:8888"
	cfg.DatabaseURL = ""

	assert.NoError(t, cfg.Validate())
}

// TestRequireTLSWarning pins the development half of the require-TLS rule the
// way TestRegistrationWarning pins its own: build has to say something when
// the shipped defaults leave TLS enforcement inert, and the condition is
// worth testing without capturing build's logger.
func TestRequireTLSWarning(t *testing.T) {
	cfg := validConfig()
	cfg.Environment = "development"
	cfg.SMTPTLSMode = "off"
	cfg.SMTPRequireTLS = true

	msg, ok := requireTLSWarning(cfg)
	assert.True(t, ok)
	assert.Contains(t, msg, "SMTP_REQUIRE_TLS")

	// Offering TLS: nothing to warn about.
	offering := cfg
	offering.SMTPTLSMode = "starttls"
	_, ok = requireTLSWarning(offering)
	assert.False(t, ok)

	// Not requiring it: the operator opted out on purpose.
	notRequired := cfg
	notRequired.SMTPRequireTLS = false
	_, ok = requireTLSWarning(notRequired)
	assert.False(t, ok)

	// The api role reads neither setting.
	apiRole := cfg
	apiRole.Role = roleAPI
	_, ok = requireTLSWarning(apiRole)
	assert.False(t, ok)
}

func TestConfigLoadAppliesRoleDefaults(t *testing.T) {
	var cfg Config
	require.NoError(t, cfg.Load("TESTMV"))

	// all is today's behaviour: an existing single-binary deployment that
	// upgrades into this release and sets nothing must keep both halves.
	assert.Equal(t, "all", cfg.Role)
	assert.Equal(t, 5*time.Second, cfg.ResolveTimeout)
	// Refusing plaintext is the default; the flag exists for operators who
	// disagree.
	assert.True(t, cfg.SMTPRequireTLS)
	assert.Empty(t, cfg.APIURL)
	assert.Empty(t, cfg.InternalToken)
}

func TestResolverConfigProjection(t *testing.T) {
	cfg := validConfig()
	cfg.APIURL = "http://api.internal:8888"
	cfg.InternalToken = testInternalToken
	cfg.ResolveTimeout = 3 * time.Second

	got := cfg.resolverConfig()

	assert.Equal(t, "http://api.internal:8888", got.BaseURL)
	assert.Equal(t, testInternalToken, got.Token)
	assert.Equal(t, 3*time.Second, got.Timeout)
}

// smtpRoleConfig is a build-ready Config for the database-less SMTP pod:
// no DATABASE_URL at all, so a build that opens a pool anyway fails loudly
// instead of quietly connecting to whatever localhost is running.
func smtpRoleConfig(apiURL string) Config {
	return withInboxDefaults(Config{
		Role:            roleSMTP,
		Environment:     "test",
		ShutdownTimeout: time.Second,
		HTTPReadTimeout: 60 * time.Second,
		HTTPIdleTimeout: 120 * time.Second,
		HTTPAddress:     "127.0.0.1:0",
		SMTPAddress:     "127.0.0.1:0",
		SMTPTLSMode:     "off",
		// Explicit: TLS is off here, so requiring it would make smtpd.New
		// refuse to build. Production sets both (starttls + require).
		SMTPRequireTLS: false,
		SMTPHostname:   "mx.test",
		SMTPOpTimeout:  time.Second,

		APIURL:         apiURL,
		InternalToken:  testInternalToken,
		ResolveTimeout: 500 * time.Millisecond,

		RelayAddress: "127.0.0.1:2525",
		RelayTLSMode: "starttls",
		RelayTimeout: 60 * time.Second,

		VerifyMaxDKIMSignatures: 10,
		VerifyDNSBLRejectAt:     2,
		VerifyQuarantineAt:      0.5,
		VerifyRejectAt:          0.9,
		VerifyTimeout:           5 * time.Second,
	})
}

// TestBuildRoleSMTPHasNoDatabaseAndAnHTTPResolver is the load-bearing test for
// the whole split: the internet-facing pod must construct with no database
// credentials, resolve recipients over HTTP, and expose nothing but /healthz.
//
// It needs no docker precisely because it asserts the absence of a database —
// DatabaseURL is empty, so a build that still opened a pool would either fail
// or reach whatever Postgres happens to be listening on localhost, and either
// way this test would notice.
func TestBuildRoleSMTPHasNoDatabaseAndAnHTTPResolver(t *testing.T) {
	cfg := smtpRoleConfig("http://127.0.0.1:1")

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	d, err := build(ctx, cfg)
	require.NoError(t, err)
	defer func() { _ = d.httpLn.Close() }()
	defer func() { _ = d.smtpLn.Close() }()

	assert.Nil(t, d.pool, "the smtp role must hold no database credentials at all")
	assert.IsType(t, (*resolverapi.Client)(nil), d.resolver,
		"the smtp role must resolve recipients over HTTP, not against a pg repository")
	require.NotNil(t, d.smtpSrv, "the smtp role must still serve SMTP")
	require.NotNil(t, d.smtpLn)

	require.NotNil(t, d.handler)

	req := httptest.NewRequest(http.MethodGet, "/healthz", nil)
	rec := httptest.NewRecorder()
	d.handler.ServeHTTP(rec, req)
	assert.Equal(t, http.StatusOK, rec.Code, "the liveness probe must work in every role")

	// 404, not 401: the management API is not mounted here at all. A 401
	// would mean the routes exist and are merely refusing this caller — an
	// account surface on the one process that is exposed to the internet.
	req = httptest.NewRequest(http.MethodGet, "/v1/me", nil)
	rec = httptest.NewRecorder()
	d.handler.ServeHTTP(rec, req)
	assert.Equal(t, http.StatusNotFound, rec.Code,
		"the smtp role must not expose the management API")

	req = httptest.NewRequest(http.MethodGet, "/internal/v1/resolve?domain=example.test&local_part=hello", nil)
	req.Header.Set("Authorization", "Bearer "+testInternalToken)
	rec = httptest.NewRecorder()
	d.handler.ServeHTTP(rec, req)
	assert.Equal(t, http.StatusNotFound, rec.Code,
		"the smtp role calls the internal endpoint; it must not serve one")
}

// TestBuildRoleAPIHasNoSMTPListener is the other half: the api role binds
// no mail port, and its internal
// resolve endpoint is mounted and reachable with the configured token.
func TestBuildRoleAPIHasNoSMTPListener(t *testing.T) {
	if testing.Short() {
		t.Skip("requires docker")
	}

	pool, dsn := testpg.Start(t)
	pool.Close()

	cfg := withInboxDefaults(Config{
		Role:            roleAPI,
		Environment:     "test",
		ShutdownTimeout: time.Second,
		HTTPAddress:     "127.0.0.1:0",
		// Deliberately set, and deliberately never bound: the api role must
		// ignore every SMTP setting rather than quietly listening anyway.
		SMTPAddress:   "127.0.0.1:0",
		SMTPTLSMode:   "off",
		SMTPHostname:  "mx.test",
		SMTPOpTimeout: time.Second,
		DatabaseURL:   dsn,
		InternalToken: testInternalToken,

		VerifyMaxDKIMSignatures: 10,
		VerifyDNSBLRejectAt:     2,
		VerifyQuarantineAt:      0.5,
		VerifyRejectAt:          0.9,
		VerifyTimeout:           5 * time.Second,
	})

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	d, err := build(ctx, cfg)
	require.NoError(t, err)
	defer d.pool.Close()
	defer func() { _ = d.httpLn.Close() }()

	assert.Nil(t, d.smtpSrv, "the api role must not build an SMTP server")
	assert.Nil(t, d.smtpLn, "the api role must not bind a mail port")
	assert.Nil(t, d.relay, "the api role forwards nothing, so it needs no relay")
	require.NotNil(t, d.pool, "the api role owns the database")

	const path = "/internal/v1/resolve?domain=example.test&local_part=hello"

	req := httptest.NewRequest(http.MethodGet, path, nil)
	req.Header.Set("Authorization", "Bearer "+testInternalToken)
	rec := httptest.NewRecorder()
	d.handler.ServeHTTP(rec, req)

	var body map[string]any
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &body))
	// The database is migrated but empty, so the route answers
	// "domain_not_found" — which shares its 404 with chi's own not-found.
	// Asserting on the code, not the status, is what tells "the endpoint ran
	// and reached the pg repository" apart from "the endpoint is not there".
	assert.Equal(t, "domain_not_found", body["error"],
		"the api role must mount /internal/v1/resolve and wire it to the pg forward repository")

	// And the token actually gates it.
	req = httptest.NewRequest(http.MethodGet, path, nil)
	rec = httptest.NewRecorder()
	d.handler.ServeHTTP(rec, req)
	assert.Equal(t, http.StatusUnauthorized, rec.Code)
}

// TestRunServesOnlyTheListenersBuiltForTheRole covers the run loop's half of
// the split: with no SMTP server in deps, run must serve HTTP alone and shut
// down cleanly rather than nil-dereference on Serve or Shutdown.
func TestRunServesOnlyTheListenersBuiltForTheRole(t *testing.T) {
	httpLn, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)

	cfg := Config{Role: roleAPI, Environment: "test", ShutdownTimeout: 5 * time.Second}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	errCh := make(chan error, 1)
	go func() {
		errCh <- run(ctx, cfg, deps{
			log:     discardLogger(),
			httpLn:  httpLn,
			handler: newRouter(cfg, api.Services{}, nil, discardLogger()),
		})
	}()

	deadline := time.Now().Add(5 * time.Second)
	for {
		if time.Now().After(deadline) {
			t.Fatal("server did not start within 5 seconds")
		}
		resp, err := http.Get("http://" + httpLn.Addr().String() + "/healthz")
		if err == nil {
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				break
			}
		}
		time.Sleep(10 * time.Millisecond)
	}

	cancel()

	select {
	case err := <-errCh:
		assert.NoError(t, err, "run must shut down cleanly with no SMTP listener to drain")
	case <-time.After(5 * time.Second):
		t.Fatal("run did not return within 5 seconds after context cancel")
	}
}

// TestBuildRoleAllResolvesInProcessAndGatesTheInternalRoutesOnTheToken pins
// the deployment that has to keep working unchanged: the single-process
// deployment resolves recipients against its own database pool, with no
// HTTP hop and no token involved, and mounts the internal routes only once
// an operator sets one. Getting either wrong is invisible
// from the outside — mail still flows — which is why the dynamic type of the
// resolver is asserted rather than the daemon's behaviour.
func TestBuildRoleAllResolvesInProcessAndGatesTheInternalRoutesOnTheToken(t *testing.T) {
	if testing.Short() {
		t.Skip("requires docker")
	}

	pool, dsn := testpg.Start(t)
	pool.Close()

	const path = "/internal/v1/resolve?domain=example.test&local_part=hello"

	cfg := migrationConfig(dsn)
	cfg.Role = roleAll
	cfg.InternalToken = testInternalToken

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	d, err := build(ctx, cfg)
	require.NoError(t, err)
	defer d.pool.Close()
	defer func() { _ = d.httpLn.Close() }()
	defer func() { _ = d.smtpLn.Close() }()

	require.NotNil(t, d.smtpSrv, "the all role serves both halves")
	assert.IsType(t, (*pg.ForwardRepository)(nil), d.resolver,
		"the all role must resolve in-process, not over HTTP to itself")

	req := httptest.NewRequest(http.MethodGet, path, nil)
	req.Header.Set("Authorization", "Bearer "+testInternalToken)
	rec := httptest.NewRecorder()
	d.handler.ServeHTTP(rec, req)

	var body map[string]any
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &body))
	assert.Equal(t, "domain_not_found", body["error"],
		"with INTERNAL_TOKEN set, the all role must mount the internal routes too")

	// And with no token, the same path is simply not there: an existing
	// single-binary deployment that upgrades into this release gains no new
	// surface until it opts in.
	untokened := cfg
	untokened.InternalToken = ""
	untokened.HTTPAddress = "127.0.0.1:0"
	untokened.SMTPAddress = "127.0.0.1:0"

	d2, err := build(ctx, untokened)
	require.NoError(t, err)
	defer d2.pool.Close()
	defer func() { _ = d2.httpLn.Close() }()
	defer func() { _ = d2.smtpLn.Close() }()

	req = httptest.NewRequest(http.MethodGet, path, nil)
	req.Header.Set("Authorization", "Bearer "+testInternalToken)
	rec = httptest.NewRecorder()
	d2.handler.ServeHTTP(rec, req)

	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &body))
	assert.Equal(t, "not_found", body["error"],
		"with no INTERNAL_TOKEN the internal routes must not exist at all")
}
