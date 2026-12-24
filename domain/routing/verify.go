package routing

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"time"
)

// TXTName is the DNS name a domain's verification TXT record must be
// published under.
func TXTName(domain string) string { return "_mailvault." + domain }

// TXTValue is the exact TXT record value VerifyDomain looks for.
func TXTValue(token string) string { return "mailvault-verify=" + token }

// VerifyDomain looks up the domain's verification TXT record and updates
// its status accordingly.
//
// A DNS error that isn't "no such record" (a resolver outage, a timeout)
// leaves the domain's status untouched and returns ErrDNSUnavailable: a
// transient DNS failure must not be indistinguishable from a domain that
// genuinely failed verification, or a flaky resolver would revoke a
// previously verified domain. Anything else — no record found, or none of
// the records match — sets the status to StatusFailed and returns
// ErrVerificationFailed. A prior StatusVerified domain can move back to
// StatusFailed this way: re-verification is not one-directional.
func (uc *UseCase) VerifyDomain(ctx context.Context, userID, id string) (Domain, error) {
	d, err := uc.repo.GetDomain(ctx, userID, id)
	if err != nil {
		return Domain{}, err
	}

	recs, err := uc.dns.LookupTXT(ctx, TXTName(d.Name))
	if err != nil {
		var dnsErr *net.DNSError
		if errors.As(err, &dnsErr) && dnsErr.IsNotFound {
			recs = nil
		} else {
			// Deliberately omits the error itself: *net.DNSError carries the
			// looked-up name, which encodes the domain being verified.
			uc.log.WarnContext(ctx, "domain verification: dns lookup unavailable",
				"domain_id", id)
			return Domain{}, fmt.Errorf("%w: dns lookup failed", ErrDNSUnavailable)
		}
	}

	want := TXTValue(d.VerificationToken)
	matched := false
	for _, r := range recs {
		if strings.TrimSpace(r) == want {
			matched = true
			break
		}
	}

	if !matched {
		if err := uc.repo.SetDomainStatus(ctx, id, StatusFailed, nil); err != nil {
			return Domain{}, err
		}
		uc.log.InfoContext(ctx, "domain verification failed", "domain_id", id)
		return Domain{}, ErrVerificationFailed
	}

	now := time.Now()
	if err := uc.repo.SetDomainStatus(ctx, id, StatusVerified, &now); err != nil {
		// Another account already holds the verified claim on this name
		// (idx_domains_one_verified). The TXT record matched, so this is not
		// a verification failure in the DNS sense — but the row must not be
		// left pending either, or the caller would keep retrying a claim that
		// can never be granted while the other one stands. Recording it as
		// failed says what is true: this claim routes no mail. A failure to
		// write even that is returned as-is rather than masked, so a database
		// fault never looks like a squatting conflict.
		if errors.Is(err, ErrDomainTaken) {
			if setErr := uc.repo.SetDomainStatus(ctx, id, StatusFailed, nil); setErr != nil {
				return Domain{}, setErr
			}
			uc.log.WarnContext(ctx, "domain verification refused: already verified by another account",
				"domain_id", id)
			return Domain{}, ErrDomainTaken
		}
		return Domain{}, err
	}
	uc.log.InfoContext(ctx, "domain verified", "domain_id", id)

	return uc.repo.GetDomain(ctx, userID, id)
}
