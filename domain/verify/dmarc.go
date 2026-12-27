package verify

import (
	"bytes"
	"context"
	"errors"
	"net"
	"net/mail"
	"strings"

	"github.com/emersion/go-msgauth/dmarc"
	"golang.org/x/net/publicsuffix"
)

// CheckDMARC implements RFC 7489. Policy lookup and record parsing are
// go-msgauth/dmarc's job; identifier alignment is implemented in this file —
// it is a short, well-specified comparison (aligned and organisationalDomain
// below), not a parser.
//
// DMARC's evaluation depends on the outcomes of the other two checks, so
// CheckDMARC takes the already-computed SPFResult and DKIMResult rather than
// re-deriving them; the Verifier runs SPF and DKIM first.
func CheckDMARC(ctx context.Context, r Resolver, cfg Config, in Input, spf SPFResult, dkim DKIMResult) DMARCResult {
	if !cfg.EnableDMARC {
		return DMARCResult{Status: StatusNone}
	}

	from, ok := rfc5322FromDomain(in.Raw)
	if !ok {
		// A missing or unparsable From header means alignment cannot be
		// evaluated at all — there is no domain to align against. That is
		// not a DNS problem a retry would fix, so it is reported as a
		// permanent error, distinct from the StatusTempError this function
		// reserves for DNS outages. It must not panic and must not treat
		// the message as authenticated.
		return DMARCResult{Status: StatusPermError, Err: "dmarc: missing or malformed From header"}
	}

	org := organisationalDomain(from)

	rec, err := lookupDMARCRecord(ctx, r, from)
	subdomain := false
	if errors.Is(err, dmarc.ErrNoPolicy) && org != from {
		// RFC 7489 §6.6.3: a subdomain that publishes no DMARC record of
		// its own inherits the organisational domain's policy.
		rec, err = lookupDMARCRecord(ctx, r, org)
		subdomain = true
	}

	switch {
	case errors.Is(err, dmarc.ErrNoPolicy):
		// dmarc.ErrNoPolicy means no record, not a failure — most domains
		// on the internet publish no DMARC record at all.
		// Policy stays "" (the zero value) precisely because none applies.
		return DMARCResult{Status: StatusNone, FromDomain: from}
	case dmarc.IsTempFail(err):
		// A DNS failure must never be reported as StatusFail:
		// that would turn a resolver outage into a false authentication
		// failure for a domain that may well publish p=reject. wrapDNSErr
		// (used by lookupDMARCRecord's LookupTXT bridge, below) has already
		// promoted every DNS transport failure this library would
		// otherwise misclassify as permanent — REFUSED, NOTIMP, FORMERR, a
		// canceled context — into something IsTempFail recognises, so this
		// case is reached for those too, not only a library-native
		// timeout/SERVFAIL.
		return DMARCResult{Status: StatusTempError, FromDomain: from, Err: err.Error()}
	case err != nil:
		// Everything that reaches this point is a record that was fetched
		// successfully but doesn't parse (bad "v=DMARC1" body, an invalid
		// tag value, or — go-msgauth/dmarc's most common real-world case —
		// a missing mandatory "p" tag): wrapDNSErr has already routed every
		// DNS transport problem through the IsTempFail case above, so
		// nothing here is a resolver issue.
		//
		// RFC 7489 §6.6.3 step 6 is explicit about the missing/invalid "p"
		// case: "the Mail Receiver applies no DMARC processing to this
		// message" — i.e. StatusNone, not a punitive verdict against a
		// sender whose TXT record has a typo. go-msgauth/dmarc's Parse
		// fails before reaching the RFC's further "still send failure
		// reports if rua is present" refinement, and doesn't distinguish
		// "invalid p" from any other malformed tag, so StatusNone is used
		// as the closest achievable approximation for every parse failure
		// it can report, not only the missing-p case the RFC calls out by
		// name. This can never produce a false pass — SPF/DKIM alignment
		// is never evaluated on this path — so it is safe against forgery
		// even though it is lenient toward a sender's own mistake.
		return DMARCResult{Status: StatusNone, FromDomain: from, Err: err.Error()}
	}

	policy := rec.Policy
	if subdomain && rec.SubdomainPolicy != "" {
		// sp= applies only when this record was reached via the
		// organisational-domain fallback; when absent, RFC 7489 says p=
		// itself governs subdomains too, which is already what policy
		// holds.
		policy = rec.SubdomainPolicy
	}

	// Record.Percent is a *int, nil whenever the record omits "pct" — true
	// of most real records, since pct is only set while an operator ramps
	// up enforcement and 100% is the implicit default the rest of the time.
	// Dereferencing it unconditionally panics on a large fraction of
	// production mail; nil must resolve to the RFC default of 100, not to
	// the zero value of int.
	percent := 100
	if rec.Percent != nil {
		percent = *rec.Percent
	}

	spfAligned := spf.Status == StatusPass && aligned(spf.Domain, from, rec.SPFAlignment)
	dkimAligned := false
	for _, sig := range dkim.Signatures {
		if sig.Status == StatusPass && aligned(sig.Domain, from, rec.DKIMAlignment) {
			dkimAligned = true
			break
		}
	}

	result := DMARCResult{
		Policy:      string(policy),
		Percent:     percent,
		SPFAligned:  spfAligned,
		DKIMAligned: dkimAligned,
		FromDomain:  from,
	}

	// DMARC passes when EITHER identifier aligns, not both — RFC 7489 §3.1:
	// a message is "DMARC compliant" if it passes with an aligned identifier
	// "for either SPF or DKIM". This is the single most commonly
	// mis-implemented DMARC rule: an aligned, passing SPF is sufficient on
	// its own, and so is one aligned, passing DKIM signature — there is no
	// requirement that both hold at once.
	if spfAligned || dkimAligned {
		result.Status = StatusPass
		return result
	}

	// Neither identifier aligned. Ordinarily that is a DMARC fail — but if
	// SPF or DKIM couldn't even be checked because of a DNS blip
	// (StatusTempError), a legitimate message from a domain publishing
	// p=reject would be bounced for an infrastructure hiccup, not a real
	// authentication failure: the leg that might have aligned and passed
	// was never actually evaluated. RFC 7489 already prescribes reporting
	// temperror when an underlying mechanism temp-fails, and Decide's rule
	// 8 turns that into a deferral rather than a reject — exactly the
	// outcome a wrong bounce should get instead.
	if spf.Status == StatusTempError || dkim.Status == StatusTempError {
		result.Status = StatusTempError
		return result
	}

	result.Status = StatusFail
	return result
}

// lookupDMARCRecord looks up domain's DMARC record.
func lookupDMARCRecord(ctx context.Context, r Resolver, domain string) (*dmarc.Record, error) {
	return dmarc.LookupWithOptions(domain, &dmarc.LookupOptions{
		// dmarc.LookupOptions.LookupTXT takes no context — bridge it to the
		// context-taking Resolver by closing over ctx, exactly as CheckDKIM
		// does, rather than dropping it or substituting context.Background().
		// LookupWithOptions itself prefixes domain with "_dmarc." before
		// calling this closure. wrapDNSErr promotes a DNS transport failure
		// this library's own classifier wouldn't otherwise recognise as
		// temporary — see wrapDNSErr's doc comment.
		LookupTXT: func(name string) ([]string, error) {
			txt, err := r.LookupTXT(ctx, name)
			return txt, wrapDNSErr(err)
		},
	})
}

// dnsTransportError re-presents a Resolver error as a net.Error reporting
// Temporary() == true, so that go-msgauth/dmarc's and go-msgauth/dkim's own
// classifiers — both of which only recognise a failure as temporary when it
// satisfies net.Error with Temporary() == true — correctly treat it as
// transient. See wrapDNSErr for why this has to happen here, before either
// library sees the error, rather than by inspecting whatever error they
// hand back afterwards.
type dnsTransportError struct{ err error }

func (e dnsTransportError) Error() string   { return e.err.Error() }
func (e dnsTransportError) Unwrap() error   { return e.err }
func (e dnsTransportError) Temporary() bool { return true }
func (e dnsTransportError) Timeout() bool   { return true }

// wrapDNSErr is the shared DNS-failure classifier for every LookupTXT bridge
// in this package that hands a Resolver's error to go-msgauth/dmarc or
// go-msgauth/dkim — both dmarc.go and dkim.go call it, so the two checks
// cannot drift apart on this.
//
// Both libraries recognise a resolver failure as temporary only via a type
// assertion, `err.(net.Error)` with `.Temporary() == true` — true for a
// *net.DNSError from a SERVFAIL or a timeout. Anything else falls through to
// each library's generic, permanent-failure branch: REFUSED, NOTIMP, and
// FORMERR all produce a *net.DNSError with *neither* IsNotFound nor
// Temporary set (Go only sets the temporary flag for SERVFAIL), and a
// canceled or expired context produces context.Canceled/DeadlineExceeded,
// which isn't a net.Error at all. Both are routine in production — a
// rate-limited or ACL'd recursor answers REFUSED, and a client disconnecting
// mid-DATA cancels the context — yet both libraries wrap them into a plain
// error built with errors.New and string concatenation, not fmt.Errorf's
// %w, discarding the original error's type in the process. That makes them
// indistinguishable, once returned, from an actually-broken published
// record — so the reclassification has to happen here, before the error is
// handed to either library, not afterwards when the type information is
// already gone.
//
// A genuine negative DNS answer (*net.DNSError with IsNotFound) is left
// alone: that's a real, permanent signal ("no such record"/NXDOMAIN), not a
// transport problem, and both libraries already handle it correctly on
// their own — dmarc.ErrNoPolicy, or (for DKIM) a permanent failure because
// the signing key genuinely does not exist.
func wrapDNSErr(err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return dnsTransportError{err}
	}
	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) && !dnsErr.IsNotFound {
		return dnsTransportError{err}
	}
	return err
}

// rfc5322FromDomain extracts the domain from the message's RFC5322.From
// header. DMARC aligns against this header, not the envelope (RFC 7489
// §3.1) — this is the one place in the pipeline that reads a header. It
// reads it from the message as it sits in memory during DATA, the only time
// the server has the plaintext.
//
// Only the domain is returned. mail.Address.Address is already just
// "local@domain" with the display name stripped out by the parser, and this
// function additionally discards the local part — neither the display name
// nor the local part may be stored or logged, so neither is ever
// held anywhere but this local variable.
//
// A message with more than one From header line, or a single From header
// naming more than one mailbox, is treated as unevaluable — the same
// treatment as a missing header — rather than silently picking the first
// address. Both shapes let an attacker aim DMARC's alignment check at a
// domain of their choosing while a mail user agent renders a different
// sender: RFC 7489 §6.6.1 places multi-valued From messages under local
// policy and notes they are typically rejected outright, and this is a
// security boundary, not a place to guess. A missing header, an unparsable
// message, or an address with no usable domain all report ok == false rather
// than panicking or erroring the pipeline — CheckDMARC turns that into
// StatusPermError.
func rfc5322FromDomain(raw []byte) (domain string, ok bool) {
	// The parser below reads a header strictly, and passes over what it
	// cannot read without a word: "From : a@bank.example" is no field to
	// it, nor is a From behind a bare carriage return. To many programs
	// that show mail to people both are the sender. So the From fields are
	// counted first the way the most lenient of those would count them, and
	// a message with more than one by that count is as unevaluable as one
	// with two plain ones: its reader could be shown a sender other than
	// the one checked here. A message with exactly one by that count, which
	// the strict parser then does not find, fails just below.
	if countFieldsNamed(raw, "From") != 1 {
		return "", false
	}
	msg, err := mail.ReadMessage(bytes.NewReader(raw))
	if err != nil {
		return "", false
	}
	// mail.Header is a map[string][]string keyed by canonicalized field
	// name; a genuinely repeated "From:" line (as opposed to one logical
	// header folded across continuation lines, which the textproto reader
	// already joins into a single value) shows up as more than one entry
	// here. mail.Header.AddressList uses Header.Get, which silently returns
	// only the first occurrence — checking this ourselves is the only way
	// to catch the second header rather than ignore it.
	if len(msg.Header["From"]) != 1 {
		return "", false
	}
	addrs, err := msg.Header.AddressList("From")
	if err != nil || len(addrs) != 1 {
		return "", false
	}
	addr := addrs[0].Address
	at := strings.LastIndexByte(addr, '@')
	if at < 0 || at == len(addr)-1 {
		return "", false
	}
	domain = strings.ToLower(strings.TrimSuffix(addr[at+1:], "."))
	if domain == "" {
		return "", false
	}
	return domain, true
}

// aligned reports whether identifier domain a aligns with RFC5322.From
// domain b under mode.
//
// Strict alignment (adkim=s / aspf=s) requires an exact match. Relaxed
// alignment — the RFC default, and what a record gets when it omits adkim/
// aspf entirely — matches on the organisational domain instead, so
// "mail.example.com" aligns with "example.com" but "a.github.io" does not
// align with "b.github.io" (see organisationalDomain). mode's zero value is
// the empty string, which is neither AlignmentStrict nor AlignmentRelaxed;
// treating anything that isn't explicitly strict as relaxed matches
// go-msgauth/dmarc's own parser, which already defaults DKIMAlignment and
// SPFAlignment to AlignmentRelaxed when the tag is absent.
func aligned(a, b string, mode dmarc.AlignmentMode) bool {
	a = strings.ToLower(strings.TrimSuffix(a, "."))
	b = strings.ToLower(strings.TrimSuffix(b, "."))
	if mode == dmarc.AlignmentStrict {
		return a == b
	}
	return organisationalDomain(a) == organisationalDomain(b)
}

// organisationalDomain returns domain's registrable ("organisational")
// domain per the Public Suffix List, via golang.org/x/net/publicsuffix —
// already in the module graph through golang.org/x/net, so this adds no new
// dependency.
//
// Relaxed alignment needs the organisational domain, and there is no
// closed-form way to compute it without the PSL. Keeping the last two
// dot-separated labels, the usual shortcut, silently merges distinct
// registrants whenever the real public suffix has more than one label:
// "a.github.io" and "b.github.io" both reduce to "github.io" under that
// rule and would be wrongly treated as one organisation, even though
// "github.io" is itself a public suffix — arbitrary strangers each register
// their own "*.github.io" — rather than a single registrant's domain the
// way "example.co.uk" is. The label count alone cannot tell "github.io"
// (a suffix) apart from "co.uk" (also a suffix, one label short of a real
// registrant's domain like "example.co.uk"); only the PSL data can.
func organisationalDomain(domain string) string {
	org, err := publicsuffix.EffectiveTLDPlusOne(domain)
	if err != nil {
		// domain is itself a public suffix (or malformed) — there is no
		// eTLD+1 strictly below it to return. Falling back to domain itself
		// keeps two different registrants under that shared suffix from
		// being merged into one organisation, which is exactly the failure
		// mode this function exists to avoid.
		return domain
	}
	return org
}
