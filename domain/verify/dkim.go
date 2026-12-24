package verify

//go:generate go run ./testdata/generate

import (
	"bytes"
	"context"
	"errors"

	"github.com/emersion/go-msgauth/dkim"
)

// CheckDKIM verifies every DKIM-Signature header field on the message and
// reports StatusPass overall if at least one signature verified, alongside
// the individual outcome of every signature actually checked — DMARC
// alignment (Task 6) needs to know which signing domain(s) passed, not just
// whether "DKIM" as a whole did.
//
// go-msgauth/dkim does the RFC 6376 work (canonicalization, header/body hash
// comparison, public key parsing); this file only adapts it to Resolver and
// to this package's Status vocabulary.
func CheckDKIM(ctx context.Context, r Resolver, cfg Config, in Input) DKIMResult {
	if !cfg.EnableDKIM {
		return DKIMResult{Status: StatusNone}
	}

	verifications, err := dkim.VerifyWithOptions(bytes.NewReader(in.Raw), &dkim.VerifyOptions{
		// dkim.VerifyOptions.LookupTXT takes no context — bridge it to the
		// context-taking Resolver by closing over ctx, rather than dropping
		// it or substituting context.Background(). A DKIM verification that
		// outlives its SMTP session is a resource leak, and the pipeline's
		// overall timeout (Task 9) relies on this context reaching every DNS
		// call CheckDKIM makes.
		// wrapDNSErr (shared with dmarc.go's LookupTXT bridge) promotes a
		// DNS transport failure — REFUSED, NOTIMP, FORMERR, a canceled
		// context — that go-msgauth/dkim's own classifier would otherwise
		// treat as permanent (see its doc comment) into something
		// dkim.IsTempFail recognises below.
		LookupTXT: func(domain string) ([]string, error) {
			txt, err := r.LookupTXT(ctx, domain)
			return txt, wrapDNSErr(err)
		},

		// go-msgauth treats MaxVerifications == 0 as "no maximum" — this is
		// easy to miss because it is the zero value, so an uninitialized
		// VerifyOptions silently has no cap. The legacy codebase left it at
		// zero: a message carrying hundreds of DKIM-Signature headers caused
		// hundreds of DNS lookups, one per signature, from a single inbound
		// message. cfg.MaxDKIMSignatures (10 by default, see DefaultConfig)
		// closes that off; excess signatures are dropped, not verified.
		MaxVerifications: cfg.MaxDKIMSignatures,
	})

	if err != nil && len(verifications) == 0 {
		// VerifyWithOptions returns a bare (non-classified) error only for a
		// structural read failure — e.g. an I/O error while hashing the
		// body — distinct from ErrTooManySignatures (which always leaves at
		// least one verification behind, since MaxDKIMSignatures > 0) and
		// distinct from a per-signature failure (which comes back as a
		// Verification.Err, not here). in.Raw is an in-memory byte slice, so
		// this is practically unreachable, but if it happens there is
		// genuinely no signature outcome to report — that is different from
		// "no signature was present" (property 3), so it is reported as
		// uncertain rather than as a confident absence.
		return DKIMResult{Status: StatusTempError}
	}
	if len(verifications) == 0 {
		// No DKIM-Signature header at all. Absence is not failure: most
		// legitimate mail from small senders is unsigned.
		return DKIMResult{Status: StatusNone}
	}

	result := DKIMResult{Signatures: make([]DKIMSignature, 0, len(verifications))}
	anyPass, anyTemp := false, false
	for _, v := range verifications {
		status := dkimVerificationStatus(v.Err)
		switch status {
		case StatusPass:
			anyPass = true
		case StatusTempError:
			anyTemp = true
		}
		result.Signatures = append(result.Signatures, DKIMSignature{
			// v.Domain is the "d=" tag: the signing domain, not a selector.
			// go-msgauth does not expose the selector (Verification carries
			// no such field), and DKIMSignature must not invent one — a
			// made-up selector would be a lie in the Authentication-Results
			// header, which states what was actually checked.
			Domain: v.Domain,
			Status: status,
		})
	}

	switch {
	case anyPass:
		result.Status = StatusPass
	case anyTemp:
		// No signature verified, but at least one couldn't be checked at
		// all because of a DNS failure. That signature might well have
		// passed; reporting a confident Fail here would be exactly the
		// "resolver outage read as forgery" mistake property 5 guards
		// against for the per-signature case, just one level up.
		result.Status = StatusTempError
	default:
		result.Status = StatusFail
	}
	if errors.Is(err, dkim.ErrTooManySignatures) {
		// Diagnostic only — a fixed library sentinel string, not anything
		// derived from the message — mirroring how CheckSPF preserves a
		// non-nil err for diagnostics without letting it affect Status.
		result.Err = err.Error()
	}
	return result
}

// dkimVerificationStatus classifies one signature's outcome. go-msgauth
// exposes only two predicates over a Verification's error — IsTempFail and
// IsPermFail — plus the implicit "everything else with Err != nil", which is
// its unexported failError category: a well-formed signature whose public
// key was fetched successfully but did not cryptographically verify (wrong
// key, or the header/body changed after signing). That unexported category
// is exactly what StatusFail means here, so it is the necessary default
// rather than a stray catch-all.
func dkimVerificationStatus(err error) Status {
	switch {
	case err == nil:
		return StatusPass
	case dkim.IsTempFail(err):
		// A DNS failure fetching the public key — or any other transient
		// lookup problem — must never read as a forged signature. Treating
		// a resolver outage as StatusFail would turn an infrastructure
		// problem into a false spam verdict.
		return StatusTempError
	case dkim.IsPermFail(err):
		return StatusPermError
	default:
		return StatusFail
	}
}
