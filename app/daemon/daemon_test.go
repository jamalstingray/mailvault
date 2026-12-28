package daemon

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/mailvault/mailvault/app/api"
	"github.com/mailvault/mailvault/app/smtpd"
	"github.com/mailvault/mailvault/domain/forward"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// discardLogger is a *slog.Logger any test in this file can pass to
// newRouter when it isn't the log output itself under test.
func discardLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

// freeAddr returns a loopback address that was free at the moment of the
// call. The listener is closed immediately, so this carries the same
// bind-close-rebind race the package-level doc on TestRunGracefulShutdown
// warns about; it is only used where that race is not the point of the test.
func freeAddr(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	addr := ln.Addr().String()
	require.NoError(t, ln.Close())
	return addr
}

func TestHealthzReturnsOK(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "/healthz", nil)
	rec := httptest.NewRecorder()

	newRouter(Config{}, api.Services{}, nil, discardLogger()).ServeHTTP(rec, req)

	assert.Equal(t, http.StatusOK, rec.Code)
	assert.JSONEq(t, `{"status":"ok"}`, rec.Body.String())
}

func TestConfigLoadAppliesDefaults(t *testing.T) {
	var cfg Config
	require.NoError(t, cfg.Load("TESTMV"))

	assert.Equal(t, "0.0.0.0:3000", cfg.HTTPAddress)
	assert.Equal(t, "development", cfg.Environment)
	assert.Equal(t, 15*time.Second, cfg.ShutdownTimeout)
	assert.Equal(t, "0.0.0.0:25", cfg.SMTPAddress)
	assert.Equal(t, "off", cfg.SMTPTLSMode)
	// Defaults ON: nothing else in this repo applies the schema, so a false
	// default would make the documented deployment start against an empty
	// database and fail every query.
	assert.True(t, cfg.DatabaseMigrate)
	assert.Equal(t, int64(26214400), cfg.SMTPMaxMessageBytes)
	assert.Equal(t, int64(102400), cfg.SMTPMaxHeaderBytes)
	assert.Equal(t, 1000, cfg.SMTPMaxHeaderFields)
	assert.Equal(t, 60, cfg.SMTPRatePerMinute)
	assert.Equal(t, 10, cfg.SMTPMaxConcurrentConnections)
	assert.Equal(t, 4, cfg.SMTPMaxConnectionsPerIP)
	assert.Equal(t, 5*time.Minute, cfg.SMTPMaxConnectionLifetime)
	assert.False(t, cfg.SMTPDebug)

	assert.True(t, cfg.VerifyEnableSPF)
	assert.True(t, cfg.VerifyEnableDKIM)
	assert.True(t, cfg.VerifyEnableDMARC)
	assert.True(t, cfg.VerifyEnableDNSBL)
	assert.Equal(t, 2, cfg.VerifyDNSBLRejectAt)
	assert.Equal(t, 10, cfg.VerifyMaxDKIMSignatures)
	assert.Equal(t, 0.5, cfg.VerifyQuarantineAt)
	assert.Equal(t, 0.9, cfg.VerifyRejectAt)
	// A fresh deployment quarantines a published DMARC p=reject rather than
	// bouncing it, until an operator has watched real traffic and opts in.
	assert.False(t, cfg.VerifyRejectOnPolicy)
	assert.Equal(t, 10*time.Second, cfg.VerifyTimeout)
	assert.Empty(t, cfg.VerifyDNSResolver)
}

func TestSMTPConfigProjectionCarriesEverySetting(t *testing.T) {
	cfg := Config{
		SMTPAddress: "1.2.3.4:2525", SMTPHostname: "mail.test",
		SMTPTLSMode: "starttls", SMTPTLSCert: "/c.pem", SMTPTLSKey: "/k.pem",
		SMTPMaxMessageBytes: 42, SMTPMaxHeaderBytes: 21, SMTPMaxHeaderFields: 5, SMTPMaxRecipients: 7,
		SMTPReadTimeout: time.Second, SMTPWriteTimeout: 2 * time.Second,
		SMTPRatePerMinute: 11, SMTPRateBurst: 3,
		SMTPMaxConcurrentConnections: 9,
		SMTPMaxConnectionsPerIP:      4,
		SMTPMaxConnectionLifetime:    90 * time.Second,
		SMTPOpTimeout:                4 * time.Second,
		SMTPDeliverTimeout:           75 * time.Second,
		SMTPDebug:                    true,
		SMTPRequireTLS:               true,
	}

	got := cfg.smtpConfig()

	assert.Equal(t, smtpd.Config{
		Addr: "1.2.3.4:2525", Hostname: "mail.test",
		TLSMode: smtpd.TLSStartTLS, TLSCert: "/c.pem", TLSKey: "/k.pem",
		MaxMessageBytes: 42, MaxHeaderBytes: 21, MaxHeaderFields: 5, MaxRecipients: 7,
		ReadTimeout: time.Second, WriteTimeout: 2 * time.Second,
		RatePerMinute: 11, RateBurst: 3,
		MaxConcurrentConnections: 9,
		MaxConnectionsPerIP:      4,
		MaxConnectionLifetime:    90 * time.Second,
		OpTimeout:                4 * time.Second,
		DeliverTimeout:           75 * time.Second,
		Debug:                    true,
		RequireTLS:               true,
	}, got)
}

// TestSMTPConfigProjectionDisablesRequireTLSWhenModeIsOff pins the one place
// the two defaults SMTP_REQUIRE_TLS=true and SMTP_TLS_MODE=off are reconciled.
// smtpd.New rejects that combination unconditionally — it has no notion of
// environment — but it is tolerated in development, where it must stay a
// warning and leave enforcement inert. The projection is what keeps the two
// consistent: smtpd never sees "require TLS on a listener that offers none".
func TestSMTPConfigProjectionDisablesRequireTLSWhenModeIsOff(t *testing.T) {
	cfg := Config{SMTPTLSMode: "off", SMTPRequireTLS: true}

	assert.False(t, cfg.smtpConfig().RequireTLS,
		"with TLS off there is nothing to require, and smtpd.New would refuse to build")

	for _, mode := range []string{"starttls", "implicit"} {
		cfg.SMTPTLSMode = mode
		assert.True(t, cfg.smtpConfig().RequireTLS, mode)
	}
}

func TestConfigLoadRejectsANegativeRateBurstFromTheEnvironment(t *testing.T) {
	t.Setenv("TESTMV_SMTP_RATE_BURST", "-5")

	var cfg Config
	err := cfg.Load("TESTMV")

	require.Error(t, err)
	assert.Contains(t, err.Error(), "SMTP_RATE_BURST")
}

func TestValidateRejectsANegativeRateBurst(t *testing.T) {
	// A negative burst leaves the token bucket permanently below its own
	// ceiling: it starts under one token and can never refill past it, so
	// every inbound connection is denied. That is a daemon that runs and logs
	// normally while refusing all mail — it must fail at startup instead.
	cfg := validConfig()
	cfg.SMTPRateBurst = -1

	err := cfg.Validate()

	require.Error(t, err)
	assert.Contains(t, err.Error(), "SMTP_RATE_BURST")
}

func TestValidateAcceptsZeroAndPositiveRateBurst(t *testing.T) {
	// Zero is the documented way to disable the rate limiter entirely
	// (see Config.SMTPRatePerMinute), so it must not be rejected here.
	for _, burst := range []int{0, 1, 20} {
		cfg := validConfig()
		cfg.SMTPRateBurst = burst
		assert.NoError(t, cfg.Validate(), "burst %d", burst)
	}
}

func TestConfigLoadRejectsANegativeMaxConcurrentConnectionsFromTheEnvironment(t *testing.T) {
	t.Setenv("TESTMV_SMTP_MAX_CONCURRENT_CONNECTIONS", "-5")

	var cfg Config
	err := cfg.Load("TESTMV")

	require.Error(t, err)
	assert.Contains(t, err.Error(), "SMTP_MAX_CONCURRENT_CONNECTIONS")
}

func TestValidateRejectsANegativeMaxConcurrentConnections(t *testing.T) {
	// Unlike SMTP_RATE_BURST, zero already means "disabled" for this setting
	// (see limitedListener), so a negative value has no sane fallback
	// interpretation the way a negative burst has one for the rate limiter —
	// it must be rejected outright rather than silently treated as disabled.
	cfg := validConfig()
	cfg.SMTPMaxConcurrentConnections = -1

	err := cfg.Validate()

	require.Error(t, err)
	assert.Contains(t, err.Error(), "SMTP_MAX_CONCURRENT_CONNECTIONS")
}

func TestValidateAcceptsZeroAndPositiveMaxConcurrentConnections(t *testing.T) {
	// Zero is the documented way to disable the concurrency cap entirely (see
	// Config.SMTPMaxConcurrentConnections), so it must not be rejected here.
	for _, max := range []int{0, 1, 200} {
		cfg := validConfig()
		cfg.SMTPMaxConcurrentConnections = max
		assert.NoError(t, cfg.Validate(), "max %d", max)
	}
}

func TestConfigLoadRejectsANegativeMaxConnectionsPerIPFromTheEnvironment(t *testing.T) {
	t.Setenv("TESTMV_SMTP_MAX_CONNECTIONS_PER_IP", "-5")

	var cfg Config
	err := cfg.Load("TESTMV")

	require.Error(t, err)
	assert.Contains(t, err.Error(), "SMTP_MAX_CONNECTIONS_PER_IP")
}

func TestValidateRejectsANegativeMaxConnectionsPerIP(t *testing.T) {
	// Same shape as SMTP_MAX_CONCURRENT_CONNECTIONS: zero is the documented
	// "disabled", so only a negative value is a mistake worth rejecting.
	cfg := validConfig()
	cfg.SMTPMaxConnectionsPerIP = -1

	err := cfg.Validate()

	require.Error(t, err)
	assert.Contains(t, err.Error(), "SMTP_MAX_CONNECTIONS_PER_IP")
}

func TestValidateAcceptsZeroAndPositiveMaxConnectionsPerIP(t *testing.T) {
	for _, max := range []int{0, 1, 10} {
		cfg := validConfig()
		cfg.SMTPMaxConnectionsPerIP = max
		assert.NoError(t, cfg.Validate(), "max %d", max)
	}
}

func TestConfigLoadRejectsANegativeMaxConnectionLifetimeFromTheEnvironment(t *testing.T) {
	t.Setenv("TESTMV_SMTP_MAX_CONNECTION_LIFETIME", "-5s")

	var cfg Config
	err := cfg.Load("TESTMV")

	require.Error(t, err)
	assert.Contains(t, err.Error(), "SMTP_MAX_CONNECTION_LIFETIME")
}

func TestValidateRejectsANegativeMaxConnectionLifetime(t *testing.T) {
	// Zero disables the lifetime cap by design (see its field doc comment),
	// so only a negative value needs rejecting here.
	cfg := validConfig()
	cfg.SMTPMaxConnectionLifetime = -time.Second

	err := cfg.Validate()

	require.Error(t, err)
	assert.Contains(t, err.Error(), "SMTP_MAX_CONNECTION_LIFETIME")
}

func TestValidateAcceptsZeroAndPositiveMaxConnectionLifetime(t *testing.T) {
	for _, d := range []time.Duration{0, time.Second, 5 * time.Minute} {
		cfg := validConfig()
		cfg.SMTPMaxConnectionLifetime = d
		assert.NoError(t, cfg.Validate(), "lifetime %s", d)
	}
}

func TestValidateRejectsANonPositiveShutdownTimeout(t *testing.T) {
	// A zero or negative deadline hands run's shutdown logic an
	// already-expired context: both servers would report a timeout on an
	// ordinary SIGTERM, exactly the non-zero-exit-on-rolling-restart failure
	// this whole requirement exists to prevent.
	for _, d := range []time.Duration{0, -time.Second} {
		cfg := validConfig()
		cfg.ShutdownTimeout = d

		err := cfg.Validate()

		require.Error(t, err, "ShutdownTimeout %s", d)
		assert.Contains(t, err.Error(), "SHUTDOWN_TIMEOUT")
	}
}

func TestValidateAcceptsAPositiveShutdownTimeout(t *testing.T) {
	cfg := validConfig()
	assert.NoError(t, cfg.Validate())
}

func TestValidateRejectsANonPositiveSMTPOpTimeout(t *testing.T) {
	// context.WithTimeout(ctx, 0) yields an already-expired context, so every
	// Resolve and Deliver call in app/smtpd fails instantly. The daemon logs
	// and health-checks normally while 451-ing all inbound mail — the same
	// silent-refusal failure that motivated the SMTP_RATE_BURST guard.
	for _, d := range []time.Duration{0, -time.Second} {
		cfg := validConfig()
		cfg.SMTPOpTimeout = d

		err := cfg.Validate()

		require.Error(t, err, "SMTPOpTimeout %s", d)
		assert.Contains(t, err.Error(), "SMTP_OP_TIMEOUT")
	}
}

func TestValidateAcceptsAPositiveSMTPOpTimeout(t *testing.T) {
	cfg := validConfig()
	cfg.SMTPOpTimeout = time.Second
	assert.NoError(t, cfg.Validate())
}

func TestValidateRejectsANonPositiveSMTPMaxMessageBytes(t *testing.T) {
	// go-smtp treats zero as "unlimited", not "use the default", so a
	// non-positive value silently removes the per-connection read limit.
	for _, n := range []int64{0, -1} {
		cfg := validConfig()
		cfg.SMTPMaxMessageBytes = n

		err := cfg.Validate()

		require.Error(t, err, "SMTPMaxMessageBytes %d", n)
		assert.Contains(t, err.Error(), "SMTP_MAX_MESSAGE_BYTES")
	}
}

func TestValidateRejectsANonPositiveSMTPMaxHeaderBytes(t *testing.T) {
	// Zero reaches smtpd as "no limit", and the limit is what keeps one
	// message's header from holding a processor for as long as it likes.
	for _, n := range []int64{0, -1} {
		cfg := validConfig()
		cfg.SMTPMaxHeaderBytes = n

		err := cfg.Validate()

		require.Error(t, err, "SMTPMaxHeaderBytes %d", n)
		assert.Contains(t, err.Error(), "SMTP_MAX_HEADER_BYTES")
	}
	for _, n := range []int{0, -1} {
		cfg := validConfig()
		cfg.SMTPMaxHeaderFields = n

		err := cfg.Validate()

		require.Error(t, err, "SMTPMaxHeaderFields %d", n)
		assert.Contains(t, err.Error(), "SMTP_MAX_HEADER_FIELDS")
	}
}

func TestValidateAcceptsAPositiveSMTPMaxMessageBytes(t *testing.T) {
	cfg := validConfig()
	cfg.SMTPMaxMessageBytes = 1
	assert.NoError(t, cfg.Validate())
}

// stubDeliverer satisfies smtpd.Deliverer for lifecycle tests that never send
// a message.
type stubDeliverer struct{}

func (stubDeliverer) Resolve(context.Context, string) (forward.Route, error) {
	return forward.Route{}, forward.ErrRecipientNotFound
}

func (stubDeliverer) Deliver(context.Context, []forward.Route, []byte, forward.Envelope) error {
	return errors.New("not implemented")
}
