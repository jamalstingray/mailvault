package daemon

import (
	"testing"
	"time"

	relaysmtp "github.com/mailvault/mailvault/gateways/relay/smtp"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// --- Relay, forwarding, deliver-timeout, and registration settings ---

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
