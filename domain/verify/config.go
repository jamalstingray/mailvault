package verify

import "time"

// Config holds the pipeline's settings.
//
// This is the domain-layer config: plain Go values, no environment tags. The
// process-level Config (app/daemon/config.go) uses github.com/ardanlabs/conf/v3
// to source its own fields from the environment and populates one of these
// from them; that wiring belongs to the app layer, not here.
type Config struct {
	EnableSPF   bool
	EnableDKIM  bool
	EnableDMARC bool
	EnableDNSBL bool

	// DNSBLZones are the blocklist zones queried for the sending IP, e.g.
	// "zen.spamhaus.org". Empty disables IP blocklist lookups.
	DNSBLZones []string
	// DNSBLDomainZones are queried for the sender's domain, e.g. "dbl.spamhaus.org".
	DNSBLDomainZones []string
	// DNSBLRejectAt is how many independent listings force a reject.
	DNSBLRejectAt int

	// MaxDKIMSignatures caps signature verifications per message. Must be > 0:
	// go-msgauth treats zero as unlimited, and each signature costs a DNS lookup.
	MaxDKIMSignatures int

	// QuarantineAt and RejectAt are the score thresholds used only when DMARC
	// publishes no enforcing policy. See Decide.
	QuarantineAt float64
	RejectAt     float64

	// RejectOnPolicy enforces a published DMARC p=reject. When false, such a
	// message is quarantined instead — the safe default for a new deployment.
	RejectOnPolicy bool

	// Timeout bounds the whole pipeline, DNS included.
	Timeout time.Duration

	// RspamdURL is the base URL of an rspamd instance (e.g.
	// "http://127.0.0.1:11334"). Empty (the default) means rspamd is off:
	// no HTTP client is ever constructed and CheckRspamd is never called, so
	// a fresh single-binary deployment runs on authentication and reputation
	// alone. Setting it is the only way to opt into content-aware
	// filtering; there is no other switch.
	RspamdURL string

	// RspamdTimeout bounds only the rspamd HTTP call, separately from and
	// shorter than Timeout above. rspamd is an optional filter a message
	// must still clear the rest of the pipeline without: if it were bound by
	// the same deadline as the DNS-heavy checks, a slow or hung rspamd could
	// consume the whole verification budget and turn an optional extra
	// signal into the reason every check after it reports StatusTempError.
	RspamdTimeout time.Duration
}

// DefaultConfig returns the settings a fresh deployment should start with:
// every check on, and enforcement conservative until an operator has watched
// real traffic and opted into rejecting rather than quarantining.
func DefaultConfig() Config {
	return Config{
		EnableSPF:   true,
		EnableDKIM:  true,
		EnableDMARC: true,
		EnableDNSBL: true,

		// DNSBLZones and DNSBLDomainZones are deliberately left empty here:
		// which blocklist provider to query is an operator choice (most,
		// including Spamhaus, restrict free public use for commercial
		// senders), not something this package should bake in as a compiled-
		// in default. With EnableDNSBL true and no zones configured, the
		// check runs and costs nothing — no DNS query is made — until an
		// operator opts into specific zones.
		DNSBLRejectAt: 2,

		// go-msgauth treats zero as "unlimited", turning a message with
		// hundreds of signatures into hundreds of DNS lookups. Legitimate
		// mail rarely carries more than two or three; 10 leaves headroom
		// without opening that door.
		MaxDKIMSignatures: 10,

		QuarantineAt: 0.5,
		RejectAt:     0.9,

		// A fresh deployment has not yet seen its own traffic patterns, so a
		// published DMARC p=reject is honoured as a quarantine, not a bounce,
		// until an operator explicitly opts in (Decide, rules 5 and 6).
		RejectOnPolicy: false,

		Timeout: 10 * time.Second,

		// RspamdURL empty is the default: rspamd is opt-in (see its own doc
		// comment above), not something a fresh deployment gets by default.
		RspamdURL: "",

		// Well under Timeout's 10s, so a hung rspamd degrades to "no
		// opinion" long before it could eat the pipeline's own budget.
		RspamdTimeout: 2 * time.Second,
	}
}
