package daemon

import (
	"context"
	"database/sql"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/ardanlabs/conf/v3"
	relaysmtp "github.com/mailvault/mailvault/gateways/relay/smtp"
	"github.com/mailvault/mailvault/gateways/repository/pg"
	"github.com/mailvault/mailvault/internal/testpg"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestBuildWiresARealVerifierIntoTheSMTPConfig pins the composition: the one
// line that makes the anti-spam pipeline live in production is
// "m.cfg.Verifier = verify.New(...)" in buildMail (daemon.go). Every other
// test that exercises verification builds smtpd.Config by hand, and
// verifyConfig/dnsResolver/splitCommaList are each tested in isolation — none of
// that fails if the composition line above is ever deleted. This test calls
// build directly against a real database and asserts the smtpd.Config it
// produced actually carries a non-nil Verifier — proof the wiring happened,
// not just that its ingredients look right on their own.
//
// The relay assertion below is the same argument for the same reason: with
// RELAY_ADDRESS set, build must wire a real *relaysmtp.Client. Deleting the
// relaysmtp.New line and leaving every deployment on unconfiguredRelay
// produces a daemon that binds, reports healthy, and 451s every inbound
// message — the failure mode with the fewest visible symptoms in this whole
// package, and one that config-projection tests cannot catch.
func TestBuildWiresARealVerifierIntoTheSMTPConfig(t *testing.T) {
	if testing.Short() {
		t.Skip("requires docker")
	}

	pool, dsn := testpg.Start(t)
	pool.Close()

	cfg := withInboxDefaults(Config{
		Environment:     "test",
		ShutdownTimeout: time.Second,
		HTTPAddress:     "127.0.0.1:0",
		SMTPAddress:     "127.0.0.1:0",
		SMTPTLSMode:     "off",
		SMTPHostname:    "mx.test",
		SMTPOpTimeout:   time.Second,
		DatabaseURL:     dsn,

		RelayAddress: "127.0.0.1:2525",
		RelayTLSMode: "starttls",
		RelayTimeout: 60 * time.Second,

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
	defer func() { _ = d.smtpLn.Close() }()

	assert.NotNil(t, d.smtpCfg.Verifier,
		"build must wire a real Verifier into the SMTP listener's Config — deleting the "+
			"\"m.cfg.Verifier = verify.New(...)\" line in buildMail must make this test fail")

	assert.IsType(t, (*relaysmtp.Client)(nil), d.relay,
		"with RELAY_ADDRESS set, build must wire a real relay client — deleting the "+
			"\"relaysmtp.New(cfg.relayConfig(), log)\" line in build must make this test fail")
}

// TestBuildWiresTheAPIHandler proves the management API is reachable through
// build's own deps.handler — not merely through a router a test constructs
// by hand — by hitting a route newRouter itself mounts (/healthz) and a
// route only reachable through the api.NewRouter wiring build performs
// (/v1/me, unauthenticated). build owns its own logger, so this test asserts
// wiring only; the startup warning has its own unit test below.
func TestBuildWiresTheAPIHandler(t *testing.T) {
	if testing.Short() {
		t.Skip("requires docker")
	}

	pool, dsn := testpg.Start(t)
	pool.Close()

	cfg := withInboxDefaults(Config{
		Environment:     "test",
		ShutdownTimeout: time.Second,
		HTTPAddress:     "127.0.0.1:0",
		SMTPAddress:     "127.0.0.1:0",
		SMTPTLSMode:     "off",
		SMTPHostname:    "mx.test",
		SMTPOpTimeout:   time.Second,
		DatabaseURL:     dsn,

		RelayAddress: "127.0.0.1:2525",
		RelayTLSMode: "starttls",
		RelayTimeout: 60 * time.Second,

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
	defer func() { _ = d.smtpLn.Close() }()

	require.NotNil(t, d.handler, "build must set deps.handler")

	req := httptest.NewRequest(http.MethodGet, "/healthz", nil)
	rec := httptest.NewRecorder()
	d.handler.ServeHTTP(rec, req)
	assert.Equal(t, http.StatusOK, rec.Code, "deps.handler must serve /healthz")

	req = httptest.NewRequest(http.MethodGet, "/v1/me", nil)
	rec = httptest.NewRecorder()
	d.handler.ServeHTTP(rec, req)
	require.Equal(t, http.StatusUnauthorized, rec.Code,
		"deps.handler must reach the API mounted by build, not just /healthz")

	var body map[string]any
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &body))
	assert.Equal(t, "unauthorized", body["error"])
}

// TestRegistrationWarning pins the pure helper build consults before
// deciding whether to log a warning: registration that an operator opened
// on purpose, anywhere but a development deployment, is still worth a line
// at every start, since it means anyone who can reach the host can create
// an account.
func TestRegistrationWarning(t *testing.T) {
	msg, ok := registrationWarning(Config{Environment: "production", RegistrationOpen: true})
	assert.True(t, ok)
	assert.Contains(t, msg, "REGISTRATION_OPEN")

	// Any name that is not "development" is a deployment somebody can reach.
	_, ok = registrationWarning(Config{Environment: "staging", RegistrationOpen: true})
	assert.True(t, ok)

	// The smtp role serves no API, so it has no registration to leave open.
	_, ok = registrationWarning(Config{Environment: "production", Role: "smtp", RegistrationOpen: true})
	assert.False(t, ok)

	msg, ok = registrationWarning(Config{Environment: "production", RegistrationToken: "s3cret"})
	assert.False(t, ok)
	assert.Empty(t, msg)

	// A development server is open with nothing said, and says nothing.
	for _, open := range []bool{false, true} {
		msg, ok = registrationWarning(Config{Environment: "development", RegistrationOpen: open})
		assert.False(t, ok)
		assert.Empty(t, msg)
	}
}

// TestValidate_SaysWhoMayRegisterOutsideDevelopment: a server that somebody
// can reach does not start until its operator has said who may create an
// account on it, with a token or by opening it on purpose. Forgetting the
// token used to leave it open with a line in the log.
func TestValidate_SaysWhoMayRegisterOutsideDevelopment(t *testing.T) {
	for _, env := range []string{"production", "staging"} {
		cfg := validConfig()
		cfg.Environment = env
		cfg.RegistrationToken = ""

		err := cfg.Validate()
		require.Error(t, err, env)
		// It names both ways out.
		assert.Contains(t, err.Error(), "REGISTRATION_TOKEN")
		assert.Contains(t, err.Error(), "REGISTRATION_OPEN")

		cfg.RegistrationOpen = true
		require.NoError(t, cfg.Validate(), "%s, opened on purpose", env)
	}

	// Both at once is two answers to one question.
	cfg := validConfig()
	cfg.RegistrationOpen = true
	err := cfg.Validate()
	require.Error(t, err)
	assert.Contains(t, err.Error(), "REGISTRATION_OPEN")
	assert.NotContains(t, err.Error(), cfg.RegistrationToken, "the token is a secret")

	// The smtp role has no registration to restrict.
	cfg = validConfigFor(t, roleSMTP)
	cfg.RegistrationToken = ""
	require.NoError(t, cfg.Validate())
}

// TestValidate_ADevelopmentServerRegistersAnyoneWithNothingSet: the quick
// start is a server started with no settings at all.
func TestValidate_ADevelopmentServerRegistersAnyoneWithNothingSet(t *testing.T) {
	var cfg Config
	// A prefix nothing sets, so that the defaults are what is read.
	_, err := conf.Parse("TESTMV_REGISTRATION_DEFAULTS", &cfg)
	require.NoError(t, err)
	require.Equal(t, "development", cfg.Environment)
	require.Empty(t, cfg.RegistrationToken)
	require.False(t, cfg.RegistrationOpen)
	require.NoError(t, cfg.Validate())
}

// TestBuildWithoutARelayAddressFallsBackToTheUnconfiguredRelay pins the
// other half of that branch: a development daemon with no RELAY_ADDRESS
// still starts and binds (so the local loop works offline), and gets the
// relay that refuses every send rather than a nil one that would panic on
// the first message.
func TestBuildWithoutARelayAddressFallsBackToTheUnconfiguredRelay(t *testing.T) {
	if testing.Short() {
		t.Skip("requires docker")
	}

	pool, dsn := testpg.Start(t)
	pool.Close()

	cfg := withInboxDefaults(Config{
		Environment:     "development",
		ShutdownTimeout: time.Second,
		HTTPAddress:     "127.0.0.1:0",
		SMTPAddress:     "127.0.0.1:0",
		SMTPTLSMode:     "off",
		SMTPHostname:    "mx.test",
		SMTPOpTimeout:   time.Second,
		DatabaseURL:     dsn,

		VerifyMaxDKIMSignatures: 10,
		VerifyDNSBLRejectAt:     2,
		VerifyQuarantineAt:      0.5,
		VerifyRejectAt:          0.9,
		VerifyTimeout:           5 * time.Second,
	})

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	d, err := build(ctx, cfg)
	require.NoError(t, err, "a development daemon must still start without a relay")
	defer d.pool.Close()
	defer func() { _ = d.httpLn.Close() }()
	defer func() { _ = d.smtpLn.Close() }()

	assert.IsType(t, unconfiguredRelay{}, d.relay)

	_, sendErr := d.relay.Send(ctx, "mailer-daemon@mx.test", []string{"x@dest.test"}, "", []byte("hi"))
	assert.Error(t, sendErr, "the unconfigured relay must refuse, so inbound mail 451s visibly")
}

// migrationConfig is a build-ready Config pointed at dsn. It is the smallest
// valid one: every field below is either required by Validate or needed for
// build to get as far as the migration step.
func migrationConfig(dsn string) Config {
	return withInboxDefaults(Config{
		Environment:     "test",
		ShutdownTimeout: time.Second,
		HTTPReadTimeout: 60 * time.Second,
		HTTPIdleTimeout: 120 * time.Second,
		HTTPAddress:     "127.0.0.1:0",
		SMTPAddress:     "127.0.0.1:0",
		SMTPTLSMode:     "off",
		SMTPHostname:    "mx.test",
		SMTPOpTimeout:   time.Second,
		DatabaseURL:     dsn,
		DatabaseMigrate: true,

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

// emptyDatabase returns a DSN for a running Postgres with no MailVault
// schema in it: testpg.Start migrates on the way up, so this reverses that,
// leaving the same container a fresh deployment would find.
func emptyDatabase(t *testing.T) string {
	t.Helper()

	pool, dsn := testpg.Start(t)
	pool.Close()

	// pg.MigrateDown's contract wants a dedicated, short-lived *sql.DB the
	// caller closes; see its doc comment.
	db, err := sql.Open("pgx", dsn)
	require.NoError(t, err)
	require.NoError(t, pg.MigrateDown(db))
	require.NoError(t, db.Close())

	assert.False(t, addressesTableExists(t, dsn), "the fixture must actually be empty")
	return dsn
}

// addressesTableExists reports whether the schema has been applied to dsn.
func addressesTableExists(t *testing.T, dsn string) bool {
	t.Helper()

	db, err := sql.Open("pgx", dsn)
	require.NoError(t, err)
	defer func() { _ = db.Close() }()

	var count int
	require.NoError(t, db.QueryRow(
		`SELECT count(*) FROM information_schema.tables
		 WHERE table_schema = 'public' AND table_name = 'addresses'`,
	).Scan(&count))
	return count == 1
}

// TestBuildAppliesMigrationsToAnEmptyDatabase pins the promise the README's
// quick start makes: "make build && ./build/mailvaultd" is the whole
// deployment. Nothing else in this repo runs migrations — there is no
// migrate binary, no Makefile target, no init container — so without this
// the very first start against a fresh database bound both ports, reported
// healthy, and failed every single query.
func TestBuildAppliesMigrationsToAnEmptyDatabase(t *testing.T) {
	if testing.Short() {
		t.Skip("requires docker")
	}

	dsn := emptyDatabase(t)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	d, err := build(ctx, migrationConfig(dsn))
	require.NoError(t, err)
	defer d.pool.Close()
	defer func() { _ = d.httpLn.Close() }()
	defer func() { _ = d.smtpLn.Close() }()

	assert.True(t, addressesTableExists(t, dsn),
		"build must apply the embedded migrations before serving")
}

// TestBuildSkipsMigrationsWhenDisabled is the other half: an operator who
// runs migrations out of band (a deploy step, a DBA, a read-only role that
// cannot take the migration advisory lock) must be able to turn this off,
// and the daemon must still start.
func TestBuildSkipsMigrationsWhenDisabled(t *testing.T) {
	if testing.Short() {
		t.Skip("requires docker")
	}

	dsn := emptyDatabase(t)

	cfg := migrationConfig(dsn)
	cfg.DatabaseMigrate = false

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	d, err := build(ctx, cfg)
	require.NoError(t, err, "DATABASE_MIGRATE=false must not stop the daemon starting")
	defer d.pool.Close()
	defer func() { _ = d.httpLn.Close() }()
	defer func() { _ = d.smtpLn.Close() }()

	assert.False(t, addressesTableExists(t, dsn),
		"with DATABASE_MIGRATE=false the daemon must leave the schema alone")
}

// DATABASE_URL is where the size of the pool is set: pool_max_conns is
// pgxpool's own parameter, and there is no setting beside it. The schema is
// applied over a second connection opened from the same URL, and that one
// took every parameter it did not know for a PostgreSQL setting, so a URL
// that sized the pool stopped the daemon at startup, with "unrecognized
// configuration parameter", unless migrations were turned off.
func TestBuildStore_TakesThePoolsSizeFromTheURLAndStillMigrates(t *testing.T) {
	if testing.Short() {
		t.Skip("requires docker")
	}
	pool, dsn := testpg.Start(t)
	pool.Close()

	cfg := migrationConfig(dsn + "&pool_max_conns=3&pool_max_conn_idle_time=1m")
	require.True(t, cfg.DatabaseMigrate)

	st, err := buildStore(context.Background(), cfg, func(string) error { return nil }, slog.New(slog.DiscardHandler))
	require.NoError(t, err)
	defer st.pool.Close()

	assert.EqualValues(t, 3, st.pool.Config().MaxConns)
	assert.Equal(t, time.Minute, st.pool.Config().MaxConnIdleTime)
}
