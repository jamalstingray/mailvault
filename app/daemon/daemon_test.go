package daemon

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"filippo.io/age"
	"github.com/mailvault/mailvault/app/smtpd"
	"github.com/mailvault/mailvault/domain/forward"
	"github.com/mailvault/mailvault/domain/inbox"
	relaysmtp "github.com/mailvault/mailvault/gateways/relay/smtp"
	"github.com/mailvault/mailvault/gateways/repository/pg"
	resolverapi "github.com/mailvault/mailvault/gateways/resolver/api"
	"github.com/mailvault/mailvault/internal/testpg"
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

	newRouter(Config{}, nil, nil, nil, nil, nil, nil, nil, discardLogger()).ServeHTTP(rec, req)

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
		SMTPMaxMessageBytes: 42, SMTPMaxRecipients: 7,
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
		MaxMessageBytes: 42, MaxRecipients: 7,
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
// environment — but spec §4 tolerates it in development, where it must stay a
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
	// Zero is the documented way to disable the L0 rate limiter entirely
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

func TestValidateAcceptsAPositiveSMTPMaxMessageBytes(t *testing.T) {
	cfg := validConfig()
	cfg.SMTPMaxMessageBytes = 1
	assert.NoError(t, cfg.Validate())
}

// --- Task 10: anti-spam pipeline config guards ---

func TestValidateRejectsANonPositiveVerifyMaxDKIMSignatures(t *testing.T) {
	// go-msgauth treats zero as "unlimited" for MaxVerifications, turning a
	// message carrying hundreds of DKIM signatures into hundreds of DNS
	// lookups.
	for _, n := range []int{0, -1} {
		cfg := validConfig()
		cfg.VerifyMaxDKIMSignatures = n

		err := cfg.Validate()

		require.Error(t, err, "VerifyMaxDKIMSignatures %d", n)
		assert.Contains(t, err.Error(), "VERIFY_MAX_DKIM_SIGNATURES")
	}
}

func TestValidateAcceptsAPositiveVerifyMaxDKIMSignatures(t *testing.T) {
	cfg := validConfig()
	cfg.VerifyMaxDKIMSignatures = 1
	assert.NoError(t, cfg.Validate())
}

func TestValidateRejectsANonPositiveVerifyDNSBLRejectAt(t *testing.T) {
	// len(nil) >= 0 is true, so zero here would make Decide's rule 1 match
	// every message, listed on a blocklist or not.
	for _, n := range []int{0, -1} {
		cfg := validConfig()
		cfg.VerifyDNSBLRejectAt = n

		err := cfg.Validate()

		require.Error(t, err, "VerifyDNSBLRejectAt %d", n)
		assert.Contains(t, err.Error(), "VERIFY_DNSBL_REJECT_AT")
	}
}

func TestValidateAcceptsAPositiveVerifyDNSBLRejectAt(t *testing.T) {
	cfg := validConfig()
	cfg.VerifyDNSBLRejectAt = 1
	assert.NoError(t, cfg.Validate())
}

func TestValidateRejectsDMARCEnabledWithBothSPFAndDKIMDisabled(t *testing.T) {
	// With neither identifier able to align, every message from a domain
	// that publishes DMARC lands on StatusFail and is quarantined or
	// rejected wholesale — a catastrophic misconfiguration that looks
	// individually reasonable one toggle at a time.
	cfg := validConfig()
	cfg.VerifyEnableDMARC = true
	cfg.VerifyEnableSPF = false
	cfg.VerifyEnableDKIM = false

	err := cfg.Validate()

	require.Error(t, err)
	assert.Contains(t, err.Error(), "VERIFY_ENABLE_DMARC")
}

func TestValidateAcceptsDMARCEnabledWithEitherSPFOrDKIMEnabled(t *testing.T) {
	for _, tc := range []struct {
		name      string
		spf, dkim bool
	}{
		{"SPF only", true, false},
		{"DKIM only", false, true},
		{"both", true, true},
	} {
		cfg := validConfig()
		cfg.VerifyEnableDMARC = true
		cfg.VerifyEnableSPF = tc.spf
		cfg.VerifyEnableDKIM = tc.dkim

		assert.NoError(t, cfg.Validate(), tc.name)
	}
}

func TestValidateAcceptsDMARCDisabledWithBothSPFAndDKIMDisabled(t *testing.T) {
	// The guard is specifically about DMARC needing an aligned identifier —
	// DMARC itself being off makes the combination harmless.
	cfg := validConfig()
	cfg.VerifyEnableDMARC = false
	cfg.VerifyEnableSPF = false
	cfg.VerifyEnableDKIM = false

	assert.NoError(t, cfg.Validate())
}

func TestValidateRejectsVerifyQuarantineAtOutOfRange(t *testing.T) {
	for _, v := range []float64{-0.1, 1.1} {
		cfg := validConfig()
		cfg.VerifyQuarantineAt = v

		err := cfg.Validate()

		require.Error(t, err, "VerifyQuarantineAt %v", v)
		assert.Contains(t, err.Error(), "VERIFY_QUARANTINE_AT")
	}
}

func TestValidateRejectsVerifyRejectAtOutOfRange(t *testing.T) {
	for _, v := range []float64{-0.1, 1.1} {
		cfg := validConfig()
		cfg.VerifyRejectAt = v

		err := cfg.Validate()

		require.Error(t, err, "VerifyRejectAt %v", v)
		assert.Contains(t, err.Error(), "VERIFY_REJECT_AT")
	}
}

func TestValidateAcceptsVerifyThresholdsAtTheBoundaries(t *testing.T) {
	cfg := validConfig()
	cfg.VerifyQuarantineAt = 0
	cfg.VerifyRejectAt = 1
	assert.NoError(t, cfg.Validate())
}

func TestValidateRejectsVerifyQuarantineAtAboveVerifyRejectAt(t *testing.T) {
	cfg := validConfig()
	cfg.VerifyQuarantineAt = 0.9
	cfg.VerifyRejectAt = 0.5

	err := cfg.Validate()

	require.Error(t, err)
	assert.Contains(t, err.Error(), "VERIFY_QUARANTINE_AT")
	assert.Contains(t, err.Error(), "VERIFY_REJECT_AT")
}

func TestValidateAcceptsVerifyQuarantineAtEqualToVerifyRejectAt(t *testing.T) {
	cfg := validConfig()
	cfg.VerifyQuarantineAt = 0.7
	cfg.VerifyRejectAt = 0.7
	assert.NoError(t, cfg.Validate())
}

// TestValidateRejectsANonPositiveVerifyTimeout is review finding 1: a zero
// VERIFY_TIMEOUT yields an already-expired context, so every check inside
// Verify reports StatusTempError before it can even run and Decide's ladder
// returns ActionTempFail for every message — the daemon 451s all inbound
// mail while looking perfectly healthy, the identical failure mode
// SMTP_OP_TIMEOUT's guard already prevents four lines above.
func TestValidateRejectsANonPositiveVerifyTimeout(t *testing.T) {
	for _, d := range []time.Duration{0, -time.Second} {
		cfg := validConfig()
		cfg.VerifyTimeout = d

		err := cfg.Validate()

		require.Error(t, err, "VerifyTimeout %s", d)
		assert.Contains(t, err.Error(), "VERIFY_TIMEOUT")
	}
}

func TestValidateAcceptsAPositiveVerifyTimeout(t *testing.T) {
	cfg := validConfig()
	cfg.VerifyTimeout = time.Second
	assert.NoError(t, cfg.Validate())
}

func TestConfigLoadRejectsANonPositiveVerifyTimeoutFromTheEnvironment(t *testing.T) {
	t.Setenv("TESTMV_VERIFY_TIMEOUT", "0s")

	var cfg Config
	err := cfg.Load("TESTMV")

	require.Error(t, err)
	assert.Contains(t, err.Error(), "VERIFY_TIMEOUT")
}

// TestValidateRejectsAVerifyDNSResolverWithNoPort is review finding 6: a
// bare host with no port (a natural typo — "8.8.8.8" instead of
// "8.8.8.8:53") makes every dial the resolver attempts fail with "missing
// port in address", so every check temp-errors and the daemon 451s all
// inbound mail while starting up cleanly — the same silent-total-outage
// class as a zero VerifyTimeout.
func TestValidateRejectsAVerifyDNSResolverWithNoPort(t *testing.T) {
	cfg := validConfig()
	cfg.VerifyDNSResolver = "8.8.8.8"

	err := cfg.Validate()

	require.Error(t, err)
	assert.Contains(t, err.Error(), "VERIFY_DNS_RESOLVER")
}

func TestValidateAcceptsAnEmptyVerifyDNSResolver(t *testing.T) {
	// Empty is the documented default: the system resolver.
	cfg := validConfig()
	cfg.VerifyDNSResolver = ""
	assert.NoError(t, cfg.Validate())
}

func TestValidateAcceptsAVerifyDNSResolverWithAPort(t *testing.T) {
	cfg := validConfig()
	cfg.VerifyDNSResolver = "1.1.1.1:53"
	assert.NoError(t, cfg.Validate())
}

func TestConfigLoadRejectsANonPositiveVerifyMaxDKIMSignaturesFromTheEnvironment(t *testing.T) {
	t.Setenv("TESTMV_VERIFY_MAX_DKIM_SIGNATURES", "0")

	var cfg Config
	err := cfg.Load("TESTMV")

	require.Error(t, err)
	assert.Contains(t, err.Error(), "VERIFY_MAX_DKIM_SIGNATURES")
}

// TestValidateRejectsANonPositiveVerifyRspamdTimeoutWhenConfigured pins
// task-11-brief.md property 4's supporting guard: once VERIFY_RSPAMD_URL is
// set, a non-positive VERIFY_RSPAMD_TIMEOUT hands every rspamd call an
// already-expired context — CheckRspamd would fail every message with
// StatusTempError, which never fails delivery on its own (property 3), but
// silently makes rspamd permanently inert while the operator believes it's
// running.
func TestValidateRejectsANonPositiveVerifyRspamdTimeoutWhenConfigured(t *testing.T) {
	for _, d := range []time.Duration{0, -time.Second} {
		cfg := validConfig()
		cfg.VerifyRspamdURL = "http://127.0.0.1:11334"
		cfg.VerifyRspamdTimeout = d

		err := cfg.Validate()

		require.Error(t, err, "VerifyRspamdTimeout %s", d)
		assert.Contains(t, err.Error(), "VERIFY_RSPAMD_TIMEOUT")
	}
}

// TestValidateAcceptsANonPositiveVerifyRspamdTimeoutWhenRspamdUnset proves
// the guard above is gated on VerifyRspamdURL being set — with rspamd
// disabled, verify.New never constructs an HTTP client at all, so an
// unconfigured VerifyRspamdTimeout is inert, not a mistake worth rejecting.
func TestValidateAcceptsANonPositiveVerifyRspamdTimeoutWhenRspamdUnset(t *testing.T) {
	cfg := validConfig()
	cfg.VerifyRspamdURL = ""
	cfg.VerifyRspamdTimeout = 0
	assert.NoError(t, cfg.Validate())
}

// TestValidateRejectsVerifyRspamdTimeoutNotShorterThanVerifyTimeout pins the
// "separately from and shorter than" half of property 4: a
// VerifyRspamdTimeout that is not strictly less than VerifyTimeout defeats
// the whole reason rspamd gets its own timeout (see the field's doc comment)
// — a slow rspamd would then be able to consume the entire pipeline budget
// after all.
func TestValidateRejectsVerifyRspamdTimeoutNotShorterThanVerifyTimeout(t *testing.T) {
	cfg := validConfig()
	cfg.VerifyRspamdURL = "http://127.0.0.1:11334"
	cfg.VerifyTimeout = 5 * time.Second
	cfg.VerifyRspamdTimeout = 5 * time.Second // equal, not shorter

	err := cfg.Validate()

	require.Error(t, err)
	assert.Contains(t, err.Error(), "VERIFY_RSPAMD_TIMEOUT")
}

func TestValidateAcceptsVerifyRspamdTimeoutShorterThanVerifyTimeout(t *testing.T) {
	cfg := validConfig()
	cfg.VerifyRspamdURL = "http://127.0.0.1:11334"
	cfg.VerifyTimeout = 5 * time.Second
	cfg.VerifyRspamdTimeout = time.Second
	assert.NoError(t, cfg.Validate())
}

func TestConfigLoadRejectsAVerifyRspamdTimeoutNotShorterThanVerifyTimeoutFromTheEnvironment(t *testing.T) {
	t.Setenv("TESTMV_VERIFY_RSPAMD_URL", "http://127.0.0.1:11334")
	t.Setenv("TESTMV_VERIFY_TIMEOUT", "5s")
	t.Setenv("TESTMV_VERIFY_RSPAMD_TIMEOUT", "5s")

	var cfg Config
	err := cfg.Load("TESTMV")

	require.Error(t, err)
	assert.Contains(t, err.Error(), "VERIFY_RSPAMD_TIMEOUT")
}

func TestVerifyConfigProjectionCarriesEverySetting(t *testing.T) {
	cfg := Config{
		VerifyEnableSPF: true, VerifyEnableDKIM: true, VerifyEnableDMARC: true, VerifyEnableDNSBL: true,
		VerifyDNSBLZones:        "zen.spamhaus.org, b.barracudacentral.org",
		VerifyDNSBLDomainZones:  "dbl.spamhaus.org",
		VerifyDNSBLRejectAt:     3,
		VerifyMaxDKIMSignatures: 5,
		VerifyQuarantineAt:      0.4, VerifyRejectAt: 0.8,
		VerifyRejectOnPolicy: true,
		VerifyTimeout:        7 * time.Second,
		VerifyRspamdURL:      "http://127.0.0.1:11334",
		VerifyRspamdTimeout:  3 * time.Second,
	}

	got := cfg.verifyConfig()

	assert.Equal(t, true, got.EnableSPF)
	assert.Equal(t, true, got.EnableDKIM)
	assert.Equal(t, true, got.EnableDMARC)
	assert.Equal(t, true, got.EnableDNSBL)
	assert.Equal(t, []string{"zen.spamhaus.org", "b.barracudacentral.org"}, got.DNSBLZones)
	assert.Equal(t, []string{"dbl.spamhaus.org"}, got.DNSBLDomainZones)
	assert.Equal(t, 3, got.DNSBLRejectAt)
	assert.Equal(t, 5, got.MaxDKIMSignatures)
	assert.Equal(t, 0.4, got.QuarantineAt)
	assert.Equal(t, 0.8, got.RejectAt)
	assert.True(t, got.RejectOnPolicy)
	assert.Equal(t, 7*time.Second, got.Timeout)
	assert.Equal(t, "http://127.0.0.1:11334", got.RspamdURL)
	assert.Equal(t, 3*time.Second, got.RspamdTimeout)
}

func TestDNSResolverEmptyAddrUsesTheSystemResolver(t *testing.T) {
	r := dnsResolver("")
	assert.Nil(t, r.Dial,
		"an empty VERIFY_DNS_RESOLVER must fall back to the system resolver, not a custom dialer")
}

func TestDNSResolverWithAddrConfiguresACustomDialer(t *testing.T) {
	r := dnsResolver("127.0.0.1:5353")
	assert.True(t, r.PreferGo)
	require.NotNil(t, r.Dial)
}

func TestSplitCommaListHandlesEmptyWhitespaceAndTrailingCommas(t *testing.T) {
	assert.Nil(t, splitCommaList(""))
	assert.Nil(t, splitCommaList("   "))
	assert.Nil(t, splitCommaList(",,"))
	assert.Equal(t, []string{"a.example", "b.example"}, splitCommaList("a.example,b.example"))
	assert.Equal(t, []string{"a.example", "b.example"}, splitCommaList(" a.example , b.example ,"))
}

// testInternalToken is a 32-character INTERNAL_TOKEN: the shortest value
// Validate accepts, so a fixture built on it also proves the boundary.
var testInternalToken = strings.Repeat("x", 32)

// validConfig returns a Config that passes Validate, for tests that want to
// vary exactly one field without tripping over the others' guards.
//
// It is a production posture on purpose (Environment "production", ROLE all,
// STARTTLS with SMTP_REQUIRE_TLS on): the guards worth having are the ones
// that only bite outside development, and a fixture that quietly sat in
// development would exercise none of them. Validate never opens the
// certificate files, so SMTPTLSCert/SMTPTLSKey can stay empty here.
func validConfig() Config {
	return withInboxDefaults(Config{
		ShutdownTimeout:         15 * time.Second,
		HTTPReadTimeout:         60 * time.Second,
		HTTPIdleTimeout:         120 * time.Second,
		SMTPOpTimeout:           10 * time.Second,
		SMTPMaxMessageBytes:     26214400,
		VerifyMaxDKIMSignatures: 10,
		VerifyDNSBLRejectAt:     2,
		VerifyQuarantineAt:      0.5,
		VerifyRejectAt:          0.9,
		VerifyTimeout:           10 * time.Second,
		RelayAddress:            "relay.test:587",
		RelayTLSMode:            "starttls",
		RelayTimeout:            60 * time.Second,
		SMTPDeliverTimeout:      90 * time.Second,
		ForwardMaxReceived:      25,
		SMTPHostname:            "mx.test",
		Environment:             "production",

		Role:           roleAll,
		DatabaseURL:    "postgres://mailvault@127.0.0.1:5432/mailvault?sslmode=disable",
		InternalToken:  testInternalToken,
		SMTPTLSMode:    "starttls",
		SMTPRequireTLS: true,
		// Below every SMTPOpTimeout any test in this file sets — including
		// TestValidateAcceptsAPositiveSMTPOpTimeout's one second — because
		// RESOLVE_TIMEOUT must stay strictly under it: the SMTP session
		// bounds Resolve with SMTP_OP_TIMEOUT, so a longer client timeout is
		// dead time the session never waits out.
		ResolveTimeout: 500 * time.Millisecond,

		// The webhook settings a role that delivers to endpoints needs
		// outside development. They are here rather than in each webhook
		// test so that every OTHER test in this file — none of which cares
		// about endpoints — keeps passing Validate on a production posture.
		WebhookSigningKey:   testWebhookSeed,
		WebhookSigningKeyID: "1",
		WebhookTimeout:      10 * time.Second,
		WebhookMaxBytes:     26214400,
	})
}

// withInboxDefaults returns cfg with every INBOX_* setting at its default. A
// Config built in code has them at zero, which Validate and build refuse.
func withInboxDefaults(cfg Config) Config {
	cfg.InboxMaxMessageBytes = 5242880
	cfg.InboxMaxMessages = 1000
	cfg.InboxMaxBytes = 104857600
	cfg.InboxRetention = 168 * time.Hour
	cfg.InboxMaxWait = 30 * time.Second
	cfg.InboxPollInterval = time.Second
	cfg.InboxMaxWaitsPerUser = 20
	cfg.InboxMaxPerUser = 10
	return cfg
}

// --- Task 7: relay, forwarding, deliver-timeout, and registration settings ---

func TestValidateRejectsEmptyRelayAddressOutsideDevelopment(t *testing.T) {
	// With no relay configured, every accepted message has nowhere to be
	// forwarded — every Deliver call would fail or hang forever.
	cfg := validConfig()
	cfg.RelayAddress = ""

	err := cfg.Validate()

	require.Error(t, err)
	assert.Contains(t, err.Error(), "RELAY_ADDRESS")
}

func TestValidateAcceptsEmptyRelayAddressInDevelopment(t *testing.T) {
	// development is exempt: a local/offline dev loop needs no relay at all.
	cfg := validConfig()
	cfg.RelayAddress = ""
	cfg.Environment = "development"

	assert.NoError(t, cfg.Validate())
}

func TestValidateRejectsRelayAddressWithoutPort(t *testing.T) {
	cfg := validConfig()
	cfg.RelayAddress = "relay.test"

	err := cfg.Validate()

	require.Error(t, err)
	assert.Contains(t, err.Error(), "RELAY_ADDRESS")
}

func TestValidateAcceptsRelayAddressWithAPort(t *testing.T) {
	cfg := validConfig()
	cfg.RelayAddress = "relay.test:587"
	assert.NoError(t, cfg.Validate())
}

func TestValidateRejectsUnknownRelayTLSMode(t *testing.T) {
	cfg := validConfig()
	cfg.RelayTLSMode = "tls"

	err := cfg.Validate()

	require.Error(t, err)
	assert.Contains(t, err.Error(), "RELAY_TLS_MODE")
}

func TestValidateAcceptsKnownRelayTLSModes(t *testing.T) {
	for _, m := range []string{"off", "starttls", "implicit"} {
		cfg := validConfig()
		cfg.RelayTLSMode = m
		assert.NoError(t, cfg.Validate(), m)
	}
}

func TestValidateRejectsANonPositiveRelayTimeout(t *testing.T) {
	// relaysmtp.New rejects any non-positive value itself, but
	// Config.Validate is where an operator's mistake should surface before
	// the daemon ever tries to build a relay client.
	for _, d := range []time.Duration{0, -time.Second} {
		cfg := validConfig()
		cfg.RelayTimeout = d

		err := cfg.Validate()

		require.Error(t, err, "RelayTimeout %s", d)
		assert.Contains(t, err.Error(), "RELAY_TIMEOUT")
	}
}

func TestValidateAcceptsAPositiveRelayTimeout(t *testing.T) {
	cfg := validConfig()
	cfg.RelayTimeout = time.Second
	// SMTPDeliverTimeout must still exceed RelayTimeout, or this would trip
	// that guard instead of proving anything about RelayTimeout itself.
	cfg.SMTPDeliverTimeout = 2 * time.Second
	assert.NoError(t, cfg.Validate())
}

func TestValidateRejectsANonPositiveForwardMaxReceived(t *testing.T) {
	// forward.New already treats non-positive as "use DefaultMaxReceived",
	// but an operator writing 0 almost certainly means "unlimited", not
	// "use the default" — this is where that mistake should surface.
	for _, n := range []int{0, -1} {
		cfg := validConfig()
		cfg.ForwardMaxReceived = n

		err := cfg.Validate()

		require.Error(t, err, "ForwardMaxReceived %d", n)
		assert.Contains(t, err.Error(), "FORWARD_MAX_RECEIVED")
	}
}

func TestValidateAcceptsAPositiveForwardMaxReceived(t *testing.T) {
	cfg := validConfig()
	cfg.ForwardMaxReceived = 1
	assert.NoError(t, cfg.Validate())
}

func TestValidateRejectsSMTPDeliverTimeoutNotGreaterThanRelayTimeout(t *testing.T) {
	// The delivery timeout wraps the relay transaction it invokes, so a
	// deadline that does not exceed RelayTimeout could expire before the
	// relay call it is supposed to bound ever gets the chance to time out on
	// its own.
	cfg := validConfig()
	cfg.SMTPDeliverTimeout = cfg.RelayTimeout

	err := cfg.Validate()

	require.Error(t, err)
	assert.Contains(t, err.Error(), "SMTP_DELIVER_TIMEOUT")
	assert.Contains(t, err.Error(), "RELAY_TIMEOUT")
}

func TestValidateAcceptsSMTPDeliverTimeoutGreaterThanRelayTimeout(t *testing.T) {
	cfg := validConfig()
	cfg.SMTPDeliverTimeout = cfg.RelayTimeout + time.Second
	assert.NoError(t, cfg.Validate())
}

func TestValidateRejectsMalformedBounceAddress(t *testing.T) {
	cfg := validConfig()
	cfg.ForwardBounceAddress = "nope"
	assert.Error(t, cfg.Validate())
}

// The default local part must never be "mailer-daemon": Postfix treats
// MAILER-DAEMON at its own myhostname as the null reverse-path and silently
// rewrites the envelope sender to <>, which voids the SPF record published for
// the bounce host. See bounceAddress in config.go.
func TestBounceAddressDefaultsToBouncesAtHostname(t *testing.T) {
	cfg := validConfig()
	assert.Equal(t, "bounces@mx.test", cfg.forwardConfig().BounceAddress)
	assert.NotContains(t, cfg.forwardConfig().BounceAddress, "mailer-daemon",
		"a mailer-daemon local part is rewritten to the null sender by Postfix relays")

	cfg.ForwardBounceAddress = "Bounce@MX.test"
	assert.Equal(t, "bounce@mx.test", cfg.forwardConfig().BounceAddress)
}

func TestRelayConfigProjectionCarriesEverySetting(t *testing.T) {
	cfg := validConfig()
	cfg.RelayUsername = "u"
	cfg.RelayPassword = "p"
	cfg.RelayTLSMode = "implicit"

	got := cfg.relayConfig()

	assert.Equal(t, "relay.test:587", got.Addr)
	assert.Equal(t, relaysmtp.TLSImplicit, got.TLSMode)
	assert.Equal(t, "u", got.Username)
	assert.Equal(t, "p", got.Password)
	assert.Equal(t, "mx.test", got.HeloName)
	assert.Equal(t, 60*time.Second, got.Timeout)
}

func TestConfigLoadAppliesRelayDefaults(t *testing.T) {
	// Isolated with a private prefix, same as every other Load-based test in
	// this file (see TestConfigLoadAppliesDefaults): Load("") would read the
	// raw, unfiltered process environment, so a developer or CI box that
	// happens to export RELAY_TLS_MODE, RELAY_TIMEOUT, SMTP_DELIVER_TIMEOUT,
	// or FORWARD_MAX_RECEIVED would silently break these default assertions.
	t.Setenv("TESTMV_RELAY_ADDRESS", "relay.test:587")
	t.Setenv("TESTMV_ENVIRONMENT", "development")

	var cfg Config
	require.NoError(t, cfg.Load("TESTMV"))

	assert.Equal(t, "starttls", cfg.RelayTLSMode)
	assert.Equal(t, 60*time.Second, cfg.RelayTimeout)
	assert.Equal(t, 90*time.Second, cfg.SMTPDeliverTimeout)
	assert.Equal(t, 25, cfg.ForwardMaxReceived)
}

func TestRunGracefulShutdownReturnsNil(t *testing.T) {
	// Listeners are injected rather than bound from an address, which removes
	// the bind-close-rebind race the previous version of this test relied on:
	// between closing the probe listener and Run binding the same port,
	// anything else on the machine could take it.
	httpLn, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	smtpLn, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)

	smtpSrv, err := smtpd.New(smtpd.Config{
		Hostname: "mail.test", TLSMode: smtpd.TLSOff,
		MaxMessageBytes: 1 << 20, MaxRecipients: 5,
		ReadTimeout: time.Second, WriteTimeout: time.Second,
		OpTimeout: time.Second,
	}, stubDeliverer{}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	require.NoError(t, err)

	cfg := Config{Environment: "test", ShutdownTimeout: 5 * time.Second}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	errCh := make(chan error, 1)
	go func() {
		errCh <- run(ctx, cfg, deps{
			log:     slog.New(slog.NewTextHandler(io.Discard, nil)),
			httpLn:  httpLn,
			smtpLn:  smtpLn,
			smtpSrv: smtpSrv,
			handler: newRouter(cfg, nil, nil, nil, nil, nil, nil, nil, discardLogger()),
		})
	}()

	// Both listeners are already bound, so the servers are reachable as soon
	// as Run picks them up. Poll /healthz to confirm the HTTP side is serving.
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
		assert.NoError(t, err, "Run should return nil on graceful shutdown")
	case <-time.After(5 * time.Second):
		t.Fatal("Run did not return within 5 seconds after context cancel")
	}
}

func TestRunReturnsNilWhenAnIdleHTTPConnectionIsHeldOpenAcrossShutdown(t *testing.T) {
	// A raw connection that never sends a request sits in http.Server's
	// StateNew for its first 5 seconds, which closeIdleConns treats as NOT
	// idle — so http.Server.Shutdown blocks until its context expires and then
	// returns context.DeadlineExceeded. Regression coverage for the bug where
	// SMTP's Shutdown call was given the only shutdown context and could
	// exhaust it before HTTP's own Shutdown call ever ran, handing HTTP an
	// already-dead context and guaranteeing exactly this failure. run must
	// give HTTP its own fresh budget and fall back to a real force-close
	// rather than let the deadline escape as an error.
	httpLn, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	smtpLn, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)

	smtpSrv, err := smtpd.New(smtpd.Config{
		Hostname: "mail.test", TLSMode: smtpd.TLSOff,
		MaxMessageBytes: 1 << 20, MaxRecipients: 5,
		ReadTimeout: time.Second, WriteTimeout: time.Second,
		OpTimeout: time.Second,
	}, stubDeliverer{}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	require.NoError(t, err)

	// Short on purpose: the test must not wait out closeIdleConns' 5-second
	// StateNew grace period, only prove that whatever budget is given is
	// honoured rather than escaping as an error.
	cfg := Config{Environment: "test", ShutdownTimeout: 200 * time.Millisecond}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	errCh := make(chan error, 1)
	go func() {
		errCh <- run(ctx, cfg, deps{
			log:     slog.New(slog.NewTextHandler(io.Discard, nil)),
			httpLn:  httpLn,
			smtpLn:  smtpLn,
			smtpSrv: smtpSrv,
			handler: newRouter(cfg, nil, nil, nil, nil, nil, nil, nil, discardLogger()),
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

	// An idle peer: connected, never sends a request. This is what pins
	// http.Server in StateNew for closeIdleConns.
	idle, err := net.Dial("tcp", httpLn.Addr().String())
	require.NoError(t, err)
	defer func() { _ = idle.Close() }()

	cancel()

	select {
	case err := <-errCh:
		assert.NoError(t, err, "run should return nil even when an idle HTTP peer forces a force-close fallback")
	case <-time.After(5 * time.Second):
		t.Fatal("run did not return within 5 seconds after context cancel")
	}
}

func TestRunListenerErrorPropagates(t *testing.T) {
	if testing.Short() {
		t.Skip("requires docker")
	}

	// build's own pool.Ping runs before either listener is bound, so a dead
	// DatabaseURL would make Run fail there instead of ever reaching the
	// bind — proving nothing about listener-bind failures. Use a real,
	// reachable database so the ping succeeds and Run's bind attempt is what
	// actually fails.
	pool, dsn := testpg.Start(t)
	pool.Close()

	// Keep a port occupied so Run's own bind fails.
	occupied, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer func() { _ = occupied.Close() }()

	cfg := withInboxDefaults(Config{
		Environment:     "test",
		ShutdownTimeout: time.Second,
		HTTPAddress:     occupied.Addr().String(),
		SMTPAddress:     "127.0.0.1:0",
		SMTPTLSMode:     "off",
		SMTPHostname:    "mx.test",
		SMTPOpTimeout:   time.Second,
		DatabaseURL:     dsn,

		// Set so build takes the configured-relay path and this test's
		// output stays free of the development-only "RELAY_ADDRESS is
		// empty" warning. Nothing here ever dials it.
		RelayAddress: "127.0.0.1:2525",
		RelayTLSMode: "starttls",
		RelayTimeout: 60 * time.Second,
	})

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// Assert on the cause, not just that Run failed: without this, a bind
	// error and a ping error look identical to the bare assert.Error this
	// test used to make, and an implementation that swallowed bind errors
	// entirely could pass it too.
	err = Run(ctx, cfg)
	require.Error(t, err)
	require.ErrorContains(t, err, occupied.Addr().String())
}

func TestRunPropagatesADatabasePingFailure(t *testing.T) {
	// Sibling to TestRunListenerErrorPropagates: this one proves build's own
	// pool.Ping (daemon.go) surfaces as Run's error, which previously had no
	// coverage of its own — the listener-bind test used to pass for this
	// reason instead, by accident.
	httpAddr := freeAddr(t)
	smtpAddr := freeAddr(t)

	cfg := withInboxDefaults(Config{
		Environment:     "test",
		ShutdownTimeout: time.Second,
		HTTPAddress:     httpAddr,
		SMTPAddress:     smtpAddr,
		SMTPTLSMode:     "off",
		SMTPOpTimeout:   time.Second,
		// Both ports are free, so nothing stops Run reaching build's
		// pool.Ping — a dead database is the only thing that can fail here.
		DatabaseURL: "postgres://nobody@127.0.0.1:1/nothing?sslmode=disable",
	})

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	err := Run(ctx, cfg)
	require.Error(t, err)
	require.ErrorContains(t, err, "database")
}

// TestBuildWiresARealVerifierIntoTheSMTPConfig is review finding 2: the one
// line that makes Task 10 live in production is
// "smtpCfg.Verifier = verify.New(...)" in build (daemon.go). Every other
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
			"\"smtpCfg.Verifier = verify.New(...)\" line in build must make this test fail")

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
// deciding whether to log a warning: open registration on a production
// deployment is the one combination worth calling out, since it means
// anyone who can reach the host can create an account.
func TestRegistrationWarning(t *testing.T) {
	msg, ok := registrationWarning(Config{Environment: "production", RegistrationToken: ""})
	assert.True(t, ok)
	assert.Contains(t, msg, "REGISTRATION_TOKEN")

	msg, ok = registrationWarning(Config{Environment: "production", RegistrationToken: "s3cret"})
	assert.False(t, ok)
	assert.Empty(t, msg)

	msg, ok = registrationWarning(Config{Environment: "development", RegistrationToken: ""})
	assert.False(t, ok)
	assert.Empty(t, msg)

	msg, ok = registrationWarning(Config{Environment: "development", RegistrationToken: "s3cret"})
	assert.False(t, ok)
	assert.Empty(t, msg)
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

	_, sendErr := d.relay.Send(ctx, "mailer-daemon@mx.test", []string{"x@dest.test"}, []byte("hi"))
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

// stubDeliverer satisfies smtpd.Deliverer for lifecycle tests that never send
// a message.
type stubDeliverer struct{}

func (stubDeliverer) Resolve(context.Context, string) (forward.Route, error) {
	return forward.Route{}, forward.ErrRecipientNotFound
}

func (stubDeliverer) Deliver(context.Context, []forward.Route, []byte, forward.Envelope) error {
	return errors.New("not implemented")
}

// --- Task 5: ROLE, so one binary is the API or the SMTP pod ---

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
	// 32 characters is the floor spec §2 fixes for the shared secret that
	// stands between the internal resolve endpoint and anyone who can reach
	// the API's port.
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

// TestValidateAcceptsResolveTimeoutNotBelowOpTimeoutForAllRole pins the fix
// for final-review finding M1: the all role resolves recipients in-process
// through pgForward and never constructs a resolverapi.Client, so
// RESOLVE_TIMEOUT has no effect on it. Before the fix this configuration
// tripped the same ordering guard as the smtp role, so a single-process
// operator who tuned SMTP_OP_TIMEOUT down could hit a startup failure over a
// setting that does nothing for them.
func TestValidateAcceptsResolveTimeoutNotBelowOpTimeoutForAllRole(t *testing.T) {
	cfg := validConfig()
	cfg.Role = roleAll
	cfg.SMTPOpTimeout = 10 * time.Second
	cfg.ResolveTimeout = 30 * time.Second

	assert.NoError(t, cfg.Validate())
}

// TestValidateRejectsNonPositiveResolveTimeoutForAllRole proves that scoping
// the ordering check to the smtp role (M1) left the positivity check exactly
// where it was: under roleServesSMTP(), which still includes all. A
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
			handler: newRouter(cfg, nil, nil, nil, nil, nil, nil, nil, discardLogger()),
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
// the row of spec §4's table that has to keep working unchanged: the
// single-process deployment resolves recipients against its own database
// pool, with no HTTP hop and no token involved, and mounts the internal
// routes only once an operator sets one. Getting either wrong is invisible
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

// --- The encrypted inbox, wired per role ---

func TestBuild_AllRoleWiresTheInboxAndItsDepositor(t *testing.T) {
	if testing.Short() {
		t.Skip("requires docker")
	}

	pool, dsn := testpg.Start(t)
	pool.Close()

	d, err := build(t.Context(), migrationConfig(dsn))
	require.NoError(t, err)
	defer d.pool.Close()
	defer func() { _ = d.httpLn.Close() }()
	defer func() { _ = d.smtpLn.Close() }()

	assert.NotNil(t, d.inboxes)
	assert.NotNil(t, d.depositor, "without a depositor, mail to an address with an inbox bounces")
}

func TestBuild_APIRoleServesInboxesAndDepositsNothing(t *testing.T) {
	if testing.Short() {
		t.Skip("requires docker")
	}

	pool, dsn := testpg.Start(t)
	pool.Close()

	cfg := migrationConfig(dsn)
	cfg.Role = roleAPI
	cfg.InternalToken = testInternalToken

	d, err := build(t.Context(), cfg)
	require.NoError(t, err)
	defer d.pool.Close()
	defer func() { _ = d.httpLn.Close() }()

	assert.NotNil(t, d.inboxes)
	assert.True(t, d.depositor == nil, "the api role receives no mail, so it deposits none")

	ts := httptest.NewServer(d.handler)
	defer ts.Close()

	// 401, not 404: the routes are there.
	apiDo(t, ts, http.MethodGet, "/v1/inboxes", "", nil, http.StatusUnauthorized, nil)
	// 400, not 404: so is the route the smtp role deposits through.
	apiDo(t, ts, http.MethodPost, "/internal/v1/inbox-messages", testInternalToken,
		map[string]any{}, http.StatusBadRequest, nil)

	// The recipient check is wired, and accepts what it should.
	var reg struct {
		APIKey string `json:"api_key"`
	}
	apiDo(t, ts, http.MethodPost, "/v1/register", "", map[string]any{"email": "owner@example.test"}, http.StatusCreated, &reg)
	identity, err := age.GenerateX25519Identity()
	require.NoError(t, err)
	apiDo(t, ts, http.MethodPost, "/v1/inboxes", reg.APIKey,
		map[string]any{"name": "bad", "age_recipient": "age1notakey"}, http.StatusBadRequest, nil)
	apiDo(t, ts, http.MethodPost, "/v1/inboxes", reg.APIKey,
		map[string]any{"name": "main", "age_recipient": identity.Recipient().String()}, http.StatusCreated, nil)
}

// It needs no docker because it asserts the absence of a database.
func TestBuild_SMTPRoleDepositsOverTheAPIWithNoDatabase(t *testing.T) {
	d, err := build(t.Context(), smtpRoleConfig("http://127.0.0.1:1"))
	require.NoError(t, err)
	defer func() { _ = d.httpLn.Close() }()
	defer func() { _ = d.smtpLn.Close() }()

	assert.Nil(t, d.pool)
	assert.Nil(t, d.inboxes)
	assert.NotNil(t, d.depositor)
}

// TestNewRouter_PassesTheInboxMessageLimit: left out, the API falls back to a
// limit of its own, and an operator who raised INBOX_MAX_MESSAGE_BYTES above
// that gets bounces.
func TestNewRouter_PassesTheInboxMessageLimit(t *testing.T) {
	// The use case has no repository, and would refuse this body with a 400
	// because it is not ciphertext. Only the router's body limit answers 413.
	inboxes := inbox.New(nil, inbox.Config{MaxMessageBytes: 1 << 30}, discardLogger())
	ts := httptest.NewServer(newRouter(
		Config{InternalToken: testInternalToken, InboxMaxMessageBytes: 1024},
		nil, nil, nil, nil, nil, inboxes, nil, discardLogger()))
	defer ts.Close()

	deposit := func(size int) map[string]any {
		return map[string]any{
			"inbox_id": "inbox-1", "recipient": "hello@example.com",
			"received_at": "2026-01-02T03:04:05Z", "idempotency_key": strings.Repeat("ab", 32),
			"ciphertext": make([]byte, size),
		}
	}
	const path = "/internal/v1/inbox-messages"
	apiDo(t, ts, http.MethodPost, path, testInternalToken, deposit(1024), http.StatusBadRequest, nil)
	apiDo(t, ts, http.MethodPost, path, testInternalToken, deposit(8<<10), http.StatusRequestEntityTooLarge, nil)
}

func TestRun_ShutdownReleasesHeldWaits(t *testing.T) {
	if testing.Short() {
		t.Skip("requires docker")
	}

	pool, dsn := testpg.Start(t)
	pool.Close()

	cfg := migrationConfig(dsn)
	cfg.Role = roleAPI
	cfg.InternalToken = testInternalToken
	// Well above the 5s allowed below: only releasing the wait can pass.
	cfg.ShutdownTimeout = 15 * time.Second

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	d, err := build(ctx, cfg)
	require.NoError(t, err)
	defer d.pool.Close()

	identity, err := age.GenerateX25519Identity()
	require.NoError(t, err)
	ts := httptest.NewServer(d.handler)
	defer ts.Close()
	var reg struct {
		APIKey string `json:"api_key"`
	}
	apiDo(t, ts, http.MethodPost, "/v1/register", "", map[string]any{"email": "owner@example.test"}, http.StatusCreated, &reg)
	var box struct {
		ID string `json:"id"`
	}
	apiDo(t, ts, http.MethodPost, "/v1/inboxes", reg.APIKey,
		map[string]any{"name": "main", "age_recipient": identity.Recipient().String()}, http.StatusCreated, &box)

	// Tells the test when the request has reached the server.
	arrived := make(chan struct{})
	next := d.handler
	d.handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		close(arrived)
		next.ServeHTTP(w, r)
	})

	runErr := make(chan error, 1)
	go func() { runErr <- run(ctx, cfg, d) }()

	type reply struct {
		status int
		body   string
		err    error
	}
	replies := make(chan reply, 1)
	req, err := http.NewRequest(http.MethodGet,
		"http://"+d.httpLn.Addr().String()+"/v1/inboxes/"+box.ID+"/messages?wait=30", nil)
	require.NoError(t, err)
	req.Header.Set("Authorization", "Bearer "+reg.APIKey)
	go func() {
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			replies <- reply{err: err}
			return
		}
		defer func() { _ = resp.Body.Close() }()
		body, err := io.ReadAll(resp.Body)
		replies <- reply{status: resp.StatusCode, body: string(body), err: err}
	}()

	select {
	case <-arrived:
	case <-time.After(5 * time.Second):
		t.Fatal("the request never reached the server")
	}
	select {
	case r := <-replies:
		t.Fatalf("the request was not held: %+v", r)
	case <-time.After(300 * time.Millisecond):
	}

	cancel()

	deadline := time.After(5 * time.Second)
	select {
	case r := <-replies:
		require.NoError(t, r.err)
		assert.Equal(t, http.StatusOK, r.status)
		assert.JSONEq(t, `{"messages":[],"cursor":0}`, r.body)
	case <-deadline:
		t.Fatal("the held request was not released")
	}
	select {
	case err := <-runErr:
		assert.NoError(t, err)
	case <-deadline:
		t.Fatal("run did not return")
	}
}
