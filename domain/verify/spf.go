package verify

import (
	"context"
	"fmt"
	"strings"

	"blitiri.com.ar/go/spf"
)

// CheckSPF is a thin adapter over blitiri.com.ar/go/spf.
//
// RFC 7208 is not implemented here, on purpose. The two things a
// hand-rolled evaluator gets wrong are the ones that matter: the limit is
// on DNS *lookups* (10, and 2 void), not on recursion depth, so a guard on
// nesting still lets a record with many sibling include: terms amplify
// lookups; and exists: mechanisms depend on the full macro language, not
// just %{d} and %{s}. blitiri.com.ar/go/spf enforces both budgets itself
// and supports every mechanism including macros, so this file adapts to it
// rather than reimplementing SPF parsing and evaluation.
func CheckSPF(ctx context.Context, r Resolver, cfg Config, in Input) SPFResult {
	if !cfg.EnableSPF {
		return SPFResult{Status: StatusNone}
	}

	domain := spfDomain(in.MailFrom, in.HeloDomain)

	// r satisfies spf.DNSResolver structurally (verify.Resolver is
	// deliberately the same shape, see resolver.go) — no adapter type needed.
	// Deliberately not passing OverrideLookupLimit/OverrideVoidLookupLimit:
	// the library's RFC-mandated defaults (10 and 2) are exactly the
	// lookup budget that must hold.
	res, err := spf.CheckHostWithSender(in.RemoteIP, in.HeloDomain, in.MailFrom,
		spf.WithContext(ctx),
		spf.WithResolver(r),
	)

	status, known := spfStatus(res)
	result := SPFResult{Status: status, Domain: domain}
	if !known {
		// The library's Result is a string type; new values could appear in
		// a future release. Refusing to guess keeps an unrecognised result
		// from silently becoming a false pass.
		result.Err = fmt.Sprintf("spf: unrecognised library result %q", res)
		if err != nil {
			// err often explains *why* CheckHostWithSender landed on this
			// result; on the one path where we can't trust the result at
			// all, that explanation is worth more than usual, so it's kept
			// rather than discarded.
			result.Err += ": " + err.Error()
		}
		return result
	}

	if err != nil {
		// CheckHostWithSender documents that err may be non-nil even for a
		// successful check (e.g. it names which mechanism matched); the
		// Result is authoritative. Kept only for diagnostics — SPFResult.Err
		// is never returned to the peer and is derived from the sender's own
		// published policy, not from the message.
		result.Err = err.Error()
	}
	return result
}

// spfStatus maps the library's Result to our Status exhaustively. A
// default: case here would let a result neither of us has seen before pass
// through unnoticed; spfStatus instead reports it as unknown so the caller
// can fail safe (StatusTempError, never a pass).
func spfStatus(res spf.Result) (status Status, known bool) {
	switch res {
	case spf.None:
		return StatusNone, true
	case spf.Neutral:
		return StatusNeutral, true
	case spf.Pass:
		return StatusPass, true
	case spf.Fail:
		return StatusFail, true
	case spf.SoftFail:
		return StatusSoftFail, true
	case spf.TempError:
		return StatusTempError, true
	case spf.PermError:
		return StatusPermError, true
	default:
		return StatusTempError, false
	}
}

// spfDomain returns the domain whose SPF policy CheckHostWithSender
// evaluates: the domain part of MailFrom, falling back to HeloDomain when
// MailFrom has none (RFC 7208 §2.3 — this is exactly what an empty MAIL
// FROM:<> bounce hits). CheckHostWithSender computes this same fallback
// internally to pick which domain to query, but doesn't return it, so it is
// re-derived here purely to label the result — this is address parsing, not
// SPF record parsing or evaluation, so it isn't the kind of reimplementation
// CheckSPF's doc comment warns against.
func spfDomain(mailFrom, heloDomain string) string {
	if at := strings.IndexByte(mailFrom, '@'); at >= 0 {
		if domain := mailFrom[at+1:]; domain != "" {
			return domain
		}
	}
	return heloDomain
}
