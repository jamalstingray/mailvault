package daemon

import (
	"slices"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestValidate_ChecksOnlyTheSettingsTheRoleUses is the matrix of settings
// against roles. One environment is commonly shared by the api and smtp
// halves of a split deployment, so each half must judge only what it reads:
// a value that would break the SMTP listener is no reason for the api role
// to refuse to start, and it is every reason for the roles that bind the
// mail port. Each row breaks one setting, names the roles that read it, and
// is checked on all three: refused where it is read, accepted where it is
// not.
func TestValidate_ChecksOnlyTheSettingsTheRoleUses(t *testing.T) {
	var (
		everyRole  = []string{roleAll, roleAPI, roleSMTP}
		smtpRoles  = []string{roleAll, roleSMTP} // bind the mail port
		apiRoles   = []string{roleAll, roleAPI}  // serve the API and own the database
		splitRoles = []string{roleAPI, roleSMTP}
	)
	tests := []struct {
		setting string // named in the error
		what    string
		usedBy  []string
		invalid func(*Config)
	}{
		// The SMTP listener.
		{"SMTP_OP_TIMEOUT", "zero", smtpRoles, func(c *Config) { c.SMTPOpTimeout = 0 }},
		{"SMTP_RATE_BURST", "negative", smtpRoles, func(c *Config) { c.SMTPRateBurst = -1 }},
		{"SMTP_MAX_CONCURRENT_CONNECTIONS", "negative", smtpRoles, func(c *Config) { c.SMTPMaxConcurrentConnections = -1 }},
		{"SMTP_MAX_CONNECTIONS_PER_IP", "negative", smtpRoles, func(c *Config) { c.SMTPMaxConnectionsPerIP = -1 }},
		{"SMTP_MAX_CONNECTION_LIFETIME", "negative", smtpRoles, func(c *Config) { c.SMTPMaxConnectionLifetime = -time.Second }},
		{"SMTP_MAX_MESSAGE_BYTES", "zero", smtpRoles, func(c *Config) { c.SMTPMaxMessageBytes = 0 }},
		{"SMTP_MAX_HEADER_BYTES", "zero", smtpRoles, func(c *Config) { c.SMTPMaxHeaderBytes = 0 }},
		{"SMTP_MAX_HEADER_FIELDS", "zero", smtpRoles, func(c *Config) { c.SMTPMaxHeaderFields = 0 }},
		{"SMTP_REQUIRE_TLS", "with no TLS offered", smtpRoles, func(c *Config) { c.SMTPRequireTLS, c.SMTPTLSMode = true, "off" }},
		{"RESOLVE_TIMEOUT", "zero", smtpRoles, func(c *Config) { c.ResolveTimeout = 0 }},

		// The anti-spam pipeline, which runs inside the SMTP session.
		{"VERIFY_MAX_DKIM_SIGNATURES", "zero", smtpRoles, func(c *Config) { c.VerifyMaxDKIMSignatures = 0 }},
		{"VERIFY_DNSBL_REJECT_AT", "zero", smtpRoles, func(c *Config) { c.VerifyDNSBLRejectAt = 0 }},
		{"VERIFY_ENABLE_DMARC", "without SPF or DKIM", smtpRoles, func(c *Config) {
			c.VerifyEnableDMARC, c.VerifyEnableSPF, c.VerifyEnableDKIM = true, false, false
		}},
		{"VERIFY_QUARANTINE_AT", "above 1", smtpRoles, func(c *Config) { c.VerifyQuarantineAt = 2 }},
		{"VERIFY_REJECT_AT", "negative", smtpRoles, func(c *Config) { c.VerifyQuarantineAt, c.VerifyRejectAt = 0, -0.5 }},
		{"VERIFY_TIMEOUT", "zero", smtpRoles, func(c *Config) { c.VerifyTimeout = 0 }},
		{"VERIFY_RSPAMD_TIMEOUT", "zero with rspamd on", smtpRoles, func(c *Config) {
			c.VerifyRspamdURL, c.VerifyRspamdTimeout = "http://rspamd.internal:11333", 0
		}},

		// The relay and forwarding.
		{"RELAY_ADDRESS", "missing", smtpRoles, func(c *Config) { c.RelayAddress = "" }},
		{"RELAY_ADDRESS", "without a port", smtpRoles, func(c *Config) { c.RelayAddress = "relay.test" }},
		{"RELAY_TLS_MODE", "unknown", smtpRoles, func(c *Config) { c.RelayTLSMode = "sometimes" }},
		{"RELAY_TIMEOUT", "zero", smtpRoles, func(c *Config) { c.RelayTimeout = 0 }},
		{"SMTP_DELIVER_TIMEOUT", "not above the relay timeout", smtpRoles, func(c *Config) { c.SMTPDeliverTimeout = c.RelayTimeout }},
		{"FORWARD_MAX_RECEIVED", "zero", smtpRoles, func(c *Config) { c.ForwardMaxReceived = 0 }},
		{"FORWARD_BOUNCE_ADDRESS", "not an address", smtpRoles, func(c *Config) { c.ForwardBounceAddress = "nobody" }},
		{"WEBHOOK_SIGNING_KEY", "missing", smtpRoles, func(c *Config) { c.WebhookSigningKey, c.WebhookSigningKeyID = "", "" }},
		{"API_URL", "missing", []string{roleSMTP}, func(c *Config) { c.APIURL = "" }},

		// The API and what it stores.
		{"DATABASE_URL", "missing", apiRoles, func(c *Config) { c.DatabaseURL = "" }},
		{"REGISTRATION_TOKEN", "missing", apiRoles, func(c *Config) { c.RegistrationToken = "" }},
		{"REGISTRATION_OPEN", "with a token", apiRoles, func(c *Config) { c.RegistrationOpen = true }},
		{"INBOX_MAX_BYTES", "zero", apiRoles, func(c *Config) { c.InboxMaxBytes = 0 }},
		{"INBOX_MAX_MESSAGE_BYTES", "above the inbox's size", apiRoles, func(c *Config) { c.InboxMaxMessageBytes = c.InboxMaxBytes + 1 }},
		{"INBOX_MAX_MESSAGES", "zero", apiRoles, func(c *Config) { c.InboxMaxMessages = 0 }},
		{"INBOX_RETENTION", "zero", apiRoles, func(c *Config) { c.InboxRetention = 0 }},
		{"INBOX_MAX_WAIT", "zero", apiRoles, func(c *Config) { c.InboxMaxWait = 0 }},
		{"INBOX_POLL_INTERVAL", "zero", apiRoles, func(c *Config) { c.InboxPollInterval = 0 }},
		{"INBOX_MAX_WAITS_PER_USER", "zero", apiRoles, func(c *Config) { c.InboxMaxWaitsPerUser = 0 }},
		{"INBOX_MAX_PER_USER", "zero", apiRoles, func(c *Config) { c.InboxMaxPerUser = 0 }},

		// Read on both sides of a split: the smtp role encrypts and sizes a
		// deposit, screens webhook URLs and delivers to them; the api role
		// stores the deposit, screens a URL when an endpoint is added and
		// sends its challenge. Every role serves HTTP and resolves DNS.
		{"INBOX_MAX_MESSAGE_BYTES", "zero", everyRole, func(c *Config) { c.InboxMaxMessageBytes = 0 }},
		{"SHUTDOWN_TIMEOUT", "zero", everyRole, func(c *Config) { c.ShutdownTimeout = 0 }},
		{"HTTP_READ_TIMEOUT", "zero", everyRole, func(c *Config) { c.HTTPReadTimeout = 0 }},
		{"HTTP_IDLE_TIMEOUT", "zero", everyRole, func(c *Config) { c.HTTPIdleTimeout = 0 }},
		{"VERIFY_DNS_RESOLVER", "without a port", everyRole, func(c *Config) { c.VerifyDNSResolver = "resolver.test" }},
		{"WEBHOOK_TIMEOUT", "zero", everyRole, func(c *Config) { c.WebhookTimeout = 0 }},
		{"WEBHOOK_MAX_BYTES", "zero", everyRole, func(c *Config) { c.WebhookMaxBytes = 0 }},
		{"WEBHOOK_DENY_CIDRS", "not a CIDR", everyRole, func(c *Config) { c.WebhookDenyCIDRs = "everything" }},
		{"WEBHOOK_SIGNING_KEY", "not base64", everyRole, func(c *Config) { c.WebhookSigningKey = "!!!" }},
		{"WEBHOOK_ALLOW_PRIVATE", "outside development", everyRole, func(c *Config) { c.WebhookAllowPrivate = true }},
		{"MTA_STS_MODE", "unknown", everyRole, func(c *Config) { c.MTASTSMode = "maybe" }},
		{"MTA_STS_MAX_AGE", "negative", everyRole, func(c *Config) { c.MTASTSMaxAge = -1 }},
		{"ROLE", "unknown", everyRole, func(c *Config) { c.Role = "worker" }},

		// What joins the two halves.
		{"INTERNAL_TOKEN", "missing", splitRoles, func(c *Config) { c.InternalToken = "" }},
		{"INTERNAL_TOKEN", "too short", everyRole, func(c *Config) { c.InternalToken = "short" }},
	}

	for _, role := range everyRole {
		cfg := validConfigFor(t, role)
		require.NoError(t, cfg.Validate(), "the %s role's starting configuration must be valid, or no row below means anything", role)
	}

	for _, tt := range tests {
		for _, role := range everyRole {
			t.Run(tt.setting+" "+tt.what+"/"+role, func(t *testing.T) {
				cfg := validConfigFor(t, role)
				tt.invalid(&cfg)

				err := cfg.Validate()

				if slices.Contains(tt.usedBy, role) {
					require.Error(t, err, "the %s role reads %s and must refuse to start", role, tt.setting)
					assert.Contains(t, err.Error(), tt.setting)
					return
				}
				assert.NoError(t, err, "the %s role does not read %s and must not refuse to start over it", role, tt.setting)
			})
		}
	}
}

// TestConfigLoad_AnAPIRoleStartsWithAnSMTPSettingItNeverReads is the case
// that prompted the matrix, through the real entry point: one environment
// shared by both halves of a split deployment, with an SMTP timeout the api
// role has no use for set to something the SMTP listener could not run on.
func TestConfigLoad_AnAPIRoleStartsWithAnSMTPSettingItNeverReads(t *testing.T) {
	shared := map[string]string{
		"TESTMV_ENVIRONMENT":            "production",
		"TESTMV_DATABASE_URL":           "postgres://mailvault@127.0.0.1:5432/mailvault?sslmode=disable",
		"TESTMV_INTERNAL_TOKEN":         testInternalToken,
		"TESTMV_REGISTRATION_TOKEN":     "a-registration-token",
		"TESTMV_API_URL":                "http://mailvault-api.example.internal:8888",
		"TESTMV_RELAY_ADDRESS":          "relay.test:587",
		"TESTMV_SMTP_TLS_MODE":          "starttls",
		"TESTMV_WEBHOOK_SIGNING_KEY":    testWebhookSeed,
		"TESTMV_WEBHOOK_SIGNING_KEY_ID": "1",
		"TESTMV_SMTP_OP_TIMEOUT":        "0s",
	}
	for name, value := range shared {
		t.Setenv(name, value)
	}

	t.Setenv("TESTMV_ROLE", roleAPI)
	var api Config
	require.NoError(t, api.Load("TESTMV"), "the api role binds no mail port")

	for _, role := range []string{roleSMTP, roleAll} {
		t.Setenv("TESTMV_ROLE", role)
		var cfg Config
		err := cfg.Load("TESTMV")
		require.Error(t, err, "the %s role runs every SMTP command under this timeout", role)
		assert.Contains(t, err.Error(), "SMTP_OP_TIMEOUT")
	}

	// With the timeout usable again the same environment starts every role,
	// so it was that one setting which stopped the two above.
	t.Setenv("TESTMV_SMTP_OP_TIMEOUT", "10s")
	for _, role := range []string{roleAll, roleAPI, roleSMTP} {
		t.Setenv("TESTMV_ROLE", role)
		var cfg Config
		require.NoError(t, cfg.Load("TESTMV"), role)
	}
}
