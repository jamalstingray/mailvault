package daemon

import (
	"encoding/base64"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/mailvault/mailvault/domain/inbox"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// testWebhookSeed is a valid base64 32-byte Ed25519 seed. It is a constant
// so that a test which needs "a seed that works" never has to care which
// one, and so the invalid-seed tests below are obviously different from it.
var testWebhookSeed = base64.StdEncoding.EncodeToString([]byte("32-byte seed for webhook signing"))

// validConfigFor is validConfig() moved onto one role, with the settings
// that role requires and no others. It exists so the webhook tests can vary
// exactly one webhook field per role without re-deriving API_URL and the
// rest of the role matrix in every test.
func validConfigFor(t *testing.T, role string) Config {
	t.Helper()
	cfg := validConfig()
	cfg.Role = role
	if role == roleSMTP {
		// Required by the smtp role only; inert elsewhere.
		cfg.APIURL = "http://mailvault-api.example.internal:8888"
	}
	return cfg
}

func TestConfig_WebhookSigningKeyIsRequiredWhereEndpointsRun(t *testing.T) {
	for _, role := range []string{roleAll, roleSMTP} {
		t.Run(role, func(t *testing.T) {
			cfg := validConfigFor(t, role)
			cfg.WebhookSigningKey = ""

			err := cfg.Validate()

			require.Error(t, err)
			assert.Contains(t, err.Error(), "WEBHOOK_SIGNING_KEY")
		})
	}
}

func TestConfig_WebhookSigningKeyIsNotRequiredForTheAPIRole(t *testing.T) {
	// The api role publishes the public half, so a key is useful there, but
	// an api-only deployment with no webhooks configured must still start.
	cfg := validConfigFor(t, roleAPI)
	cfg.WebhookSigningKey = ""

	assert.NoError(t, cfg.Validate())
}

func TestConfig_WebhookSigningKeyIsNotRequiredInDevelopment(t *testing.T) {
	// The same exemption RELAY_ADDRESS has, and for the same reason: the
	// README's "build it and run it" has to work with nothing configured.
	// Without a key the daemon wires no poster and mounts no /v1/endpoints,
	// which is loud rather than silent — endpoints simply cannot be created.
	for _, role := range []string{roleAll, roleSMTP} {
		cfg := validConfigFor(t, role)
		cfg.Environment = "development"
		// requireTLSWithoutTLS is fatal outside development only, so the
		// production posture's STARTTLS stays; nothing else changes.
		cfg.WebhookSigningKey = ""

		assert.NoError(t, cfg.Validate(), "role %q", role)
	}
}

func TestConfig_WebhookSigningKeyMustBeA32ByteSeed(t *testing.T) {
	cfg := validConfigFor(t, roleAll)
	cfg.WebhookSigningKey = base64.StdEncoding.EncodeToString([]byte("sixteen bytes!!!"))

	err := cfg.Validate()

	require.Error(t, err)
	assert.Contains(t, err.Error(), "WEBHOOK_SIGNING_KEY")
}

func TestConfig_WebhookSigningKeyMustBeBase64(t *testing.T) {
	cfg := validConfigFor(t, roleAll)
	cfg.WebhookSigningKey = "not base64 at all !!!"

	err := cfg.Validate()

	require.Error(t, err)
	assert.Contains(t, err.Error(), "WEBHOOK_SIGNING_KEY")
}

// TestConfig_WebhookSigningKeyIDRejectsHeaderSeparators pins the one
// validation the signer itself cannot usefully perform: websign.Sign
// formats "t=<unix>,k=<id>,v1=<sig>", so a key id carrying a comma or an
// equals sign silently restructures the header every receiver parses. A
// receiver would read a different key id than the one that signed, or fail
// to find v1 at all — and the signer has no way to report that at startup.
func TestConfig_WebhookSigningKeyIDRejectsHeaderSeparators(t *testing.T) {
	for _, id := range []string{"a,b", "a=b", "2026-09,v2", "k=1"} {
		cfg := validConfigFor(t, roleAll)
		cfg.WebhookSigningKeyID = id

		err := cfg.Validate()

		require.Error(t, err, "key id %q", id)
		assert.Contains(t, err.Error(), "WEBHOOK_SIGNING_KEY_ID")
	}
}

func TestConfig_WebhookSigningKeyIDIsRequiredWithAKey(t *testing.T) {
	cfg := validConfigFor(t, roleAll)
	cfg.WebhookSigningKeyID = ""

	err := cfg.Validate()

	require.Error(t, err)
	assert.Contains(t, err.Error(), "WEBHOOK_SIGNING_KEY_ID")
}

func TestConfig_WebhookDenyCIDRsMustParse(t *testing.T) {
	cfg := validConfigFor(t, roleAll)
	cfg.WebhookDenyCIDRs = "not-a-cidr"

	err := cfg.Validate()

	require.Error(t, err)
	assert.Contains(t, err.Error(), "WEBHOOK_DENY_CIDRS")
}

// TestConfig_WebhookDenyCIDRsDefaultCarriesBothRanges is the test the
// conf/v3 comma trap exists for. conf/v3 splits a struct tag's options on
// commas, so `default:100.64.0.0/10,fc00::/7` parses as the single value
// "100.64.0.0/10" and the IPv6 unique-local range is dropped without a
// word. The default therefore lives in webhookDenyCIDRs(), not in the tag,
// and this test fails if it ever moves back.
func TestConfig_WebhookDenyCIDRsDefaultCarriesBothRanges(t *testing.T) {
	var cfg Config
	require.NoError(t, cfg.Load("TESTMVWEBHOOK"))

	cidrs := cfg.webhookDenyCIDRs()

	require.Len(t, cidrs, 2, "the default must carry carrier-grade NAT and IPv6 unique-local, got %v", cidrs)
	for _, raw := range cidrs {
		_, _, err := net.ParseCIDR(raw)
		assert.NoError(t, err, "default deny cidr %q must parse", raw)
	}
	assert.Equal(t, []string{"100.64.0.0/10", "fc00::/7"}, cidrs)
}

func TestConfig_WebhookDenyCIDRsOverrideReplacesTheDefault(t *testing.T) {
	cfg := validConfigFor(t, roleAll)
	cfg.WebhookDenyCIDRs = "203.0.113.0/24, 198.51.100.0/24"

	assert.Equal(t, []string{"203.0.113.0/24", "198.51.100.0/24"}, cfg.webhookDenyCIDRs())
	assert.NoError(t, cfg.Validate())
}

func TestConfig_WebhookAllowPrivateIsRefusedOutsideDevelopment(t *testing.T) {
	// This flag removes the SSRF defence entirely. It exists for tests, and
	// a production daemon must not be able to start with it on by accident.
	cfg := validConfigFor(t, roleAll)
	cfg.Environment = "production"
	cfg.WebhookAllowPrivate = true

	err := cfg.Validate()

	require.Error(t, err)
	assert.Contains(t, err.Error(), "WEBHOOK_ALLOW_PRIVATE")
}

func TestConfig_WebhookAllowPrivateIsAcceptedInDevelopment(t *testing.T) {
	cfg := validConfigFor(t, roleAll)
	cfg.Environment = "development"
	cfg.WebhookAllowPrivate = true

	assert.NoError(t, cfg.Validate())
}

func TestConfig_WebhookTimeoutMustBePositive(t *testing.T) {
	cfg := validConfigFor(t, roleAll)
	cfg.WebhookTimeout = 0

	err := cfg.Validate()

	require.Error(t, err)
	assert.Contains(t, err.Error(), "WEBHOOK_TIMEOUT")
}

func TestConfig_WebhookMaxBytesMustBePositive(t *testing.T) {
	cfg := validConfigFor(t, roleAll)
	cfg.WebhookMaxBytes = 0

	err := cfg.Validate()

	require.Error(t, err)
	assert.Contains(t, err.Error(), "WEBHOOK_MAX_BYTES")
}

func TestConfigLoadAppliesWebhookDefaults(t *testing.T) {
	var cfg Config
	require.NoError(t, cfg.Load("TESTMVWEBHOOK"))

	assert.Equal(t, "1", cfg.WebhookSigningKeyID)
	assert.Equal(t, 10*time.Second, cfg.WebhookTimeout)
	assert.Equal(t, int64(26214400), cfg.WebhookMaxBytes,
		"the default must match SMTP_MAX_MESSAGE_BYTES so it is inert unless lowered")
	assert.False(t, cfg.WebhookAllowInsecure)
	assert.False(t, cfg.WebhookAllowPrivate)
	// No default: a baked-in signing key would let anyone forge deliveries
	// to every MailVault customer.
	assert.Empty(t, cfg.WebhookSigningKey)
}

func TestConfig_InboxDefaults(t *testing.T) {
	var cfg Config
	require.NoError(t, cfg.Load("TESTMVINBOX"))

	assert.Equal(t, int64(5242880), cfg.InboxMaxMessageBytes)
	assert.Equal(t, 1000, cfg.InboxMaxMessages)
	assert.Equal(t, int64(104857600), cfg.InboxMaxBytes)
	assert.Equal(t, 168*time.Hour, cfg.InboxRetention)
	assert.Equal(t, 30*time.Second, cfg.InboxMaxWait)
	assert.Equal(t, time.Second, cfg.InboxPollInterval)
	assert.Equal(t, 20, cfg.InboxMaxWaitsPerUser)
	assert.Equal(t, 10, cfg.InboxMaxPerUser)
}

func TestConfig_InboxValidation(t *testing.T) {
	for _, tc := range []struct {
		name    string
		mutate  func(*Config)
		wantVar string // "" means valid
	}{
		{"message bytes zero", func(c *Config) { c.InboxMaxMessageBytes = 0 }, "INBOX_MAX_MESSAGE_BYTES"},
		{"message bytes negative", func(c *Config) { c.InboxMaxMessageBytes = -1 }, "INBOX_MAX_MESSAGE_BYTES"},
		{"message bytes above the inbox's", func(c *Config) { c.InboxMaxMessageBytes = c.InboxMaxBytes + 1 }, "INBOX_MAX_MESSAGE_BYTES"},
		{"message bytes equal to the inbox's", func(c *Config) { c.InboxMaxMessageBytes = c.InboxMaxBytes }, ""},
		{"messages zero", func(c *Config) { c.InboxMaxMessages = 0 }, "INBOX_MAX_MESSAGES"},
		{"messages negative", func(c *Config) { c.InboxMaxMessages = -1 }, "INBOX_MAX_MESSAGES"},
		{"bytes zero", func(c *Config) { c.InboxMaxBytes = 0 }, "INBOX_MAX_BYTES must be positive"},
		{"bytes negative", func(c *Config) { c.InboxMaxBytes = -1 }, "INBOX_MAX_BYTES must be positive"},
		{"retention zero", func(c *Config) { c.InboxRetention = 0 }, "INBOX_RETENTION"},
		{"retention negative", func(c *Config) { c.InboxRetention = -time.Second }, "INBOX_RETENTION"},
		{"wait zero", func(c *Config) { c.InboxMaxWait = 0 }, "INBOX_MAX_WAIT must"},
		{"wait below a second", func(c *Config) { c.InboxMaxWait = time.Second - 1 }, "INBOX_MAX_WAIT must"},
		{"wait of a second", func(c *Config) { c.InboxMaxWait = time.Second }, ""},
		{"poll zero", func(c *Config) { c.InboxPollInterval = 0 }, "INBOX_POLL_INTERVAL"},
		{"poll negative", func(c *Config) { c.InboxPollInterval = -time.Second }, "INBOX_POLL_INTERVAL"},
		{"poll above the wait", func(c *Config) { c.InboxPollInterval = c.InboxMaxWait + 1 }, "INBOX_POLL_INTERVAL"},
		{"poll equal to the wait", func(c *Config) { c.InboxPollInterval = c.InboxMaxWait }, ""},
		{"waits per user zero", func(c *Config) { c.InboxMaxWaitsPerUser = 0 }, "INBOX_MAX_WAITS_PER_USER"},
		{"waits per user negative", func(c *Config) { c.InboxMaxWaitsPerUser = -1 }, "INBOX_MAX_WAITS_PER_USER"},
		{"per user zero", func(c *Config) { c.InboxMaxPerUser = 0 }, "INBOX_MAX_PER_USER"},
		{"per user negative", func(c *Config) { c.InboxMaxPerUser = -1 }, "INBOX_MAX_PER_USER"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := validConfigFor(t, roleAll)
			tc.mutate(&cfg)

			err := cfg.Validate()

			if tc.wantVar == "" {
				assert.NoError(t, err)
				return
			}
			require.Error(t, err)
			assert.Contains(t, err.Error(), tc.wantVar)
		})
	}
}

func TestInboxConfigProjectionCarriesEverySetting(t *testing.T) {
	cfg := Config{
		InboxMaxMessageBytes: 1, InboxMaxMessages: 2, InboxMaxBytes: 3,
		InboxRetention: 4, InboxMaxWait: 5, InboxPollInterval: 6,
		InboxMaxWaitsPerUser: 7, InboxMaxPerUser: 8,
	}

	assert.Equal(t, inbox.Config{
		MaxMessageBytes: 1, MaxMessages: 2, MaxBytes: 3,
		Retention: 4, MaxWait: 5, PollInterval: 6,
		MaxWaitsPerUser: 7, MaxPerUser: 8,
	}, cfg.inboxConfig())
}

func TestWebhookWarningsNameTheSettingTheyWarnAbout(t *testing.T) {
	cfg := validConfigFor(t, roleAll)
	cfg.Environment = "development"
	cfg.WebhookAllowInsecure = true
	cfg.WebhookAllowPrivate = true

	warnings := webhookWarnings(cfg)

	require.Len(t, warnings, 2)
	assert.True(t, strings.Contains(warnings[0], "WEBHOOK_ALLOW_INSECURE"), "got %q", warnings[0])
	assert.True(t, strings.Contains(warnings[1], "WEBHOOK_ALLOW_PRIVATE"), "got %q", warnings[1])

	cfg.WebhookAllowInsecure = false
	cfg.WebhookAllowPrivate = false
	assert.Empty(t, webhookWarnings(cfg))
}

// TestEgressConfigProjectionCarriesEverySetting pins the projection build
// hands egress.New. Without it, a field silently dropped here — the deny
// list, say — would leave the SSRF screen weaker than the configuration
// says and fail no test.
func TestEgressConfigProjectionCarriesEverySetting(t *testing.T) {
	cfg := validConfigFor(t, roleAll)
	cfg.WebhookDenyCIDRs = "203.0.113.0/24"
	cfg.WebhookAllowInsecure = true
	cfg.WebhookAllowPrivate = true
	cfg.Environment = "development"
	cfg.WebhookTimeout = 3 * time.Second

	got := cfg.egressConfig()

	assert.Equal(t, []string{"203.0.113.0/24"}, got.DenyCIDRs)
	assert.True(t, got.AllowInsecure)
	assert.True(t, got.AllowPrivate)
	assert.Equal(t, 3*time.Second, got.Timeout)
}
