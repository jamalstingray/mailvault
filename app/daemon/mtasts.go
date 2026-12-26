package daemon

import (
	"fmt"
	"io"
	"net/http"
	"strings"

	"github.com/mailvault/mailvault/internal/mailaddr"
)

// The MTA-STS policy (RFC 8461) the api role publishes when MTA_STS_MX is
// set. It is the daemon's endpoint rather than the management API's because
// it describes this deployment's mail infrastructure, not any account: it
// belongs beside /healthz. Publishing it is half of MTA-STS; the other half
// is DNS, which docs/running.md describes.

// mtaSTSPath is where RFC 8461 §3.3 has a sender fetch the policy, under
// https://mta-sts.<domain>.
const mtaSTSPath = "/.well-known/mta-sts.txt"

// The three policy modes RFC 8461 §3.2 defines.
const (
	mtaSTSModeEnforce = "enforce"
	mtaSTSModeTesting = "testing"
	mtaSTSModeNone    = "none"
)

// mtaSTSMaxAgeLimit is the largest max_age RFC 8461 §3.2 allows: one year.
const mtaSTSMaxAgeLimit = 31557600

// mtaSTSMode returns the effective MTA_STS_MODE. Empty means the shipped
// default, for the reason Config.role gives: conf fills the default before
// anything runs, so an empty mode was built in code and must not render as
// an empty, unparseable "mode:" line.
func (c *Config) mtaSTSMode() string {
	if c.MTASTSMode == "" {
		return mtaSTSModeTesting
	}
	return c.MTASTSMode
}

// mtaSTSMXPatterns returns MTA_STS_MX as normalised patterns, or nil when it
// is empty and no policy is published. Each entry is lowercase ASCII with
// any root dot removed — the form senders match certificate names against —
// and a leading "*." wildcard is kept as RFC 8461 §3.2 allows. Anything
// else is an error, because the result is rendered into a document other
// mail servers parse and act on: a control character or line break would
// inject policy lines, and a bare "*" would match every MX on the internet.
func (c *Config) mtaSTSMXPatterns() ([]string, error) {
	raw := splitCommaList(c.MTASTSMX)
	if len(raw) == 0 {
		return nil, nil
	}
	patterns := make([]string, 0, len(raw))
	for _, p := range raw {
		wildcard := strings.HasPrefix(p, "*.")
		host, err := mailaddr.NormalizeDomain(strings.TrimPrefix(p, "*."))
		if err != nil {
			return nil, fmt.Errorf("%q: %w", p, err)
		}
		// NormalizeDomain accepts anything IDNA can map, which is broader
		// than a name a certificate could carry. Only the letters, digits,
		// hyphens and dots of a hostname may reach the policy.
		if strings.ContainsFunc(host, isNotHostnameRune) {
			return nil, fmt.Errorf("%q is not a hostname pattern", p)
		}
		if wildcard {
			host = "*." + host
		}
		patterns = append(patterns, host)
	}
	return patterns, nil
}

// mxHost returns the hostname to advertise as this deployment's MX, or "" when
// none can be determined.
//
// It is the first non-wildcard entry of MTA_STS_MX. That setting already means
// "the hosts mail for this deployment arrives at", which is exactly what an MX
// record names, so a deployment that publishes an MTA-STS policy has already
// answered this question and needs no second knob that could drift from the
// first. A wildcard is skipped: "*.example.com" is a legal MTA-STS pattern but
// not a name an MX record can point at.
//
// Empty is a normal answer, and the API omits the MX from its DNS
// instructions rather than inventing one. A wrong MX silently black-holes a
// domain's mail, which is far worse than saying nothing.
func (c *Config) mxHost() string {
	patterns, err := c.mtaSTSMXPatterns()
	if err != nil {
		return ""
	}
	for _, p := range patterns {
		if !strings.HasPrefix(p, "*.") {
			return p
		}
	}
	return ""
}

// isNotHostnameRune reports whether r is outside the lowercase letters,
// digits, hyphen and dot a normalised hostname consists of.
func isNotHostnameRune(r rune) bool {
	switch {
	case r == '.', r == '-', r >= 'a' && r <= 'z', r >= '0' && r <= '9':
		return false
	default:
		return true
	}
}

// mtaSTSPolicy renders the policy document (RFC 8461 §3.2) for mode, the MX
// patterns and a max_age in seconds. Lines end in CRLF, which the grammar
// allows alongside LF and which Gmail's own policy uses, so the output has
// the same shape as the most widely fetched reference.
func mtaSTSPolicy(mode string, mxs []string, maxAge int) string {
	var b strings.Builder
	b.WriteString("version: STSv1\r\n")
	fmt.Fprintf(&b, "mode: %s\r\n", mode)
	for _, mx := range mxs {
		fmt.Fprintf(&b, "mx: %s\r\n", mx)
	}
	fmt.Fprintf(&b, "max_age: %d\r\n", maxAge)
	return b.String()
}

// mtaSTSHandler serves a pre-rendered policy. RFC 8461 §3.3 has the sender
// check the media type, so it is exactly text/plain with no charset
// parameter for a strict comparison to trip over, and nosniff keeps a
// browser that wanders here from second-guessing it.
func mtaSTSHandler(policy string) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		_, _ = io.WriteString(w, policy)
	}
}
