package verify

import (
	"context"
	"errors"
	"fmt"
	"net"
	"slices"
	"sort"
	"strings"
	"sync"
)

// CheckDNSBL queries DNS blocklists for the connecting IP address and,
// separately, for the sender's domain — two independently-configurable
// lookups (property 8) that share one result. This is L1 (reputation) in
// spec §6.2.
//
// Only the DNSBL lookup itself is carried over from legacy reputation.go.
// That file's checkDomainAge did not check domain age: it was MX presence,
// a count of A records, and a hardcoded suspicious-TLD list (.tk .ml .ga
// .cf .bit .onion), and its own comment admitted it was a placeholder. The
// Freenom TLDs in that list stopped being freely registrable in 2023-24,
// and .onion cannot reach an SMTP server at all, so none of that heuristic
// is reimplemented here — by explicit decision, not by oversight. If a
// change to this file starts looking like a TLD list or an MX-presence
// score, that is a sign something has gone wrong.
//
// Zones are queried concurrently: several blocklists at ~100ms of network
// latency each would otherwise make DNSBL the slowest stage of the
// pipeline, and the pipeline has an overall timeout (cfg.Timeout, enforced
// by the caller via ctx) to stay under. Concurrent completion order is
// nondeterministic, so Listings is sorted before it is returned — without
// that, a table-driven test asserting its exact contents would flake under
// `go test -count=N`. ctx is passed straight through to every goroutine's
// lookup, so a caller cancelling or timing out ctx cancels every in-flight
// lookup, not just the ones still queued.
func CheckDNSBL(ctx context.Context, r Resolver, cfg Config, in Input) DNSBLResult {
	if !cfg.EnableDNSBL {
		return DNSBLResult{Status: StatusNone}
	}

	// Blocklists such as Spamhaus's ZEN never list RFC 1918 (or RFC 4193
	// IPv6 ULA) space, so querying one about a private or loopback source
	// address can never produce a real signal — only two costs: a wasted
	// round trip, and, for a third-party blocklist operator, disclosing
	// that this server just accepted a connection from a given piece of
	// internal address space, which is topology it has no reason to leak.
	//
	// Both rationales are specific to the *source IP*: they say nothing
	// about the domain-zone lookup below, which queries the sender's
	// domain from MAIL FROM/HELO — information the client already
	// disclosed in-band, not something this server would be leaking about
	// its own topology. A deployment sitting behind a local relay sees the
	// same private/loopback source address for *every* inbound message;
	// skipping the whole check for that address, rather than just the
	// IP-zone half, would silently zero out DNSBL's entire contribution
	// for such a deployment, including the domain-zone check, which would
	// have worked and leaked nothing. So the exemption below only removes
	// the IP-zone jobs — the domain-zone block further down still runs.
	privateSource := in.RemoteIP != nil && (in.RemoteIP.IsPrivate() || in.RemoteIP.IsLoopback())

	// The one case where a private/loopback source still means "nothing to
	// check at all": no domain zones are configured either, so once the
	// IP-zone exemption above is applied there is nothing left to query
	// regardless. That is "did not run" (StatusNone), the same as the
	// disabled case, not the trivial "ran, found nothing" StatusPass an
	// empty configuration gets under property 8 — the difference being
	// that here a real IP-zone query was suppressed for this input
	// specifically, rather than never having been configured.
	if privateSource && len(cfg.DNSBLDomainZones) == 0 {
		return DNSBLResult{Status: StatusNone}
	}

	type job struct {
		zone string
		name string
	}
	var jobs []job

	if len(cfg.DNSBLZones) > 0 && in.RemoteIP != nil && !privateSource {
		if rev := reverseIPQueryName(in.RemoteIP); rev != "" {
			for _, zone := range cfg.DNSBLZones {
				jobs = append(jobs, job{zone: zone, name: rev + "." + zone})
			}
		}
	}

	if len(cfg.DNSBLDomainZones) > 0 {
		// spfDomain (spf.go) is reused rather than re-derived: "the
		// sender's domain" means the same thing here as it does for SPF —
		// MailFrom's domain, falling back to HeloDomain for a bounce's
		// empty MailFrom (RFC 7208 §2.3) — and there is no reason for the
		// two checks to disagree about it.
		//
		// spfDomain returns whatever case and trailing-dot shape the
		// client sent (MAIL FROM/HELO are not normalised on the way in);
		// aligned() (dmarc.go) already lowercases and trims a trailing dot
		// before comparing two domains for exactly this reason, and the
		// same normalisation belongs here for the same reason — without
		// it, "MAIL FROM:<a@EXAMPLE.COM.>" builds the query name
		// "EXAMPLE.COM..dbl.zone" (an empty label from the untrimmed dot),
		// which can never match a real record: silent under-blocking, not
		// a crash (Finding M2, Phase 2b review).
		if domain := strings.ToLower(strings.TrimSuffix(spfDomain(in.MailFrom, in.HeloDomain), ".")); domain != "" {
			for _, zone := range cfg.DNSBLDomainZones {
				jobs = append(jobs, job{zone: zone, name: domain + "." + zone})
			}
		}
	}

	// Empty (or unusable — no RemoteIP, no resolvable domain) zone lists, or
	// a private/loopback source whose IP-zone jobs were exempted above
	// while domain zones happened to resolve to nothing, leave nothing to
	// look up: property 8 requires zero DNS queries in that case. With
	// nothing queried there is also nothing listed, so the result is a
	// (trivial) pass, not StatusNone — StatusNone is reserved for "this
	// check did not run at all" (disabled, or the private-source-with-no-
	// domain-zones short-circuit above); this check did run, it just had
	// nothing to ask.
	if len(jobs) == 0 {
		return DNSBLResult{Status: StatusPass}
	}

	var (
		mu       sync.Mutex
		listings []string
		tempErr  bool
		// errText holds one representative diagnostic message when one or
		// more zones temp-fail. It is intentionally not deterministic
		// under concurrency: if multiple zones fail at once, whichever
		// goroutine wins the mutex race supplies the message that gets
		// kept. That's fine — DNSBLResult.Err, like every other check's
		// Err field, is diagnostic-only and never reaches the peer or gets
		// stored — but it means Err's exact text must never be asserted on
		// in a test (Status and Listings are what stay deterministic); a
		// test that pins its contents would be chasing a flake that isn't
		// a bug.
		errText string
	)

	var wg sync.WaitGroup
	wg.Add(len(jobs))
	for _, j := range jobs {
		go func(j job) {
			defer wg.Done()

			// A DNSBL answers a listed address/domain with an A record —
			// RFC 5782 §2.1: specifically an address in 127.0.0.0/8,
			// encoding a reason code — and an unlisted one with NXDOMAIN.
			// LookupIPAddr is the method that shape belongs to, not
			// LookupTXT (some lists also carry a TXT explanation, but the
			// listing itself is the A record). The returned addresses are
			// captured (not discarded, as this file used to) because
			// *which* addresses came back is the whole signal — see
			// classifyDNSBLAnswer below.
			addrs, err := r.LookupIPAddr(ctx, j.name)

			// wrapDNSErr (dmarc.go, added in Task 6) is the shared
			// DNS-failure classifier: it promotes REFUSED/NOTIMP/FORMERR
			// answers and a canceled/expired context — none of which Go
			// marks Temporary() on their own — into a recognisable
			// transport failure, and leaves a genuine NXDOMAIN
			// (*net.DNSError with IsNotFound) untouched. Reusing it here
			// keeps all four checks agreeing on what "the DNS is broken"
			// means, rather than DNSBL inventing its own classification
			// that could quietly drift from the other three.
			err = wrapDNSErr(err)

			switch {
			case err == nil:
				switch classifyDNSBLAnswer(addrs) {
				case dnsblListed:
					mu.Lock()
					listings = append(listings, j.zone)
					mu.Unlock()
				case dnsblErrorCode:
					// Finding C1, Phase 2b review: a provider's own
					// error-code reply (Spamhaus ZEN's 127.255.255.254/
					// .252/.255, and the 127.255.255.0/24 block generally)
					// means the query itself was refused — rate-limited,
					// from a public/open resolver, unauthorised — not
					// that the sender is listed. Before this fix, every
					// successful answer counted as a listing regardless
					// of its value, so this exact reply — the provider
					// telling us to stop querying — silently became "this
					// sender is listed" on every message, tripping rule
					// 1's unconditional hard reject. This is the one case
					// an operator urgently needs to know about, so it is
					// surfaced as a temp error naming the zone rather than
					// silently ignored.
					mu.Lock()
					tempErr = true
					if errText == "" {
						errText = fmt.Sprintf("dnsbl: %s: provider returned an error-code answer in 127.255.255.0/24 — the query was refused, not answered", j.zone)
					}
					mu.Unlock()
				case dnsblNotListed:
					// The provider answered, but with nothing in
					// 127.0.0.0/8 at all (an IPv6 AAAA, or an IPv4
					// address entirely outside that range) — RFC 5782
					// defines no listing meaning for that shape. Read as
					// "no listing", the same as NXDOMAIN below: a
					// provider is free to answer however it likes for a
					// name that happens to resolve for unrelated reasons,
					// and guessing at a punitive interpretation of an
					// answer the RFC doesn't define would risk the exact
					// false-positive failure mode this fix exists to
					// close. Nothing to record.
				}
			case isNXDOMAIN(err):
				// For every other DNS name in this package, NXDOMAIN means
				// "look elsewhere" or "no policy published" — informative,
				// but adjacent to an error. For a DNSBL it inverts: NXDOMAIN
				// *is* the successful, normal answer ("not listed"), and it
				// is wrapDNSErr's job (not this switch's) to have already
				// separated it from an actual transport failure. Nothing to
				// record.
			default:
				mu.Lock()
				tempErr = true
				if errText == "" {
					errText = fmt.Sprintf("dnsbl: %s: %v", j.zone, err)
				}
				mu.Unlock()
			}
		}(j)
	}
	wg.Wait()

	sort.Strings(listings)
	// The same zone name can appear in both DNSBLZones and
	// DNSBLDomainZones (an operator has no reason not to, and nothing
	// stops it) — without deduping, one physical listing from that zone
	// would count twice toward rule 1's DNSBLRejectAt threshold and twice
	// toward computeScore's 4*len(Listings) contribution. slices.Compact
	// only removes *adjacent* duplicates, which is exactly what a sorted
	// slice guarantees are the only kind left.
	listings = slices.Compact(listings)

	// A listing is a positive, high-confidence signal even when some other
	// configured zone was unreachable, so it takes priority over a temp
	// error from a different zone: one blocklist being down must not mask
	// a real hit from another, or property 6's "does not prevent the
	// others from being consulted" would be worthless in practice — the one
	// finding worth having would be thrown away anyway.
	if len(listings) > 0 {
		return DNSBLResult{Status: StatusFail, Listings: listings}
	}
	if tempErr {
		return DNSBLResult{Status: StatusTempError, Err: errText}
	}
	return DNSBLResult{Status: StatusPass}
}

// dnsblAnswerKind classifies what a successful (err == nil) LookupIPAddr
// answer for a DNSBL query means, per RFC 5782 §2.1 — see
// classifyDNSBLAnswer's doc comment for the reasoning (Finding C1, Phase 2b
// review).
type dnsblAnswerKind int

const (
	// dnsblNotListed: no returned address falls in 127.0.0.0/8 at all.
	dnsblNotListed dnsblAnswerKind = iota
	// dnsblListed: at least one returned address is in 127.0.0.0/8 and
	// outside the 127.255.255.0/24 error-code block — a genuine listing.
	dnsblListed
	// dnsblErrorCode: the provider answered from 127.255.255.0/24 — RFC
	// 5782 defines no formal meaning for this sub-block, but every major
	// provider (Spamhaus ZEN documents 127.255.255.252/.254/.255
	// explicitly) uses it to signal a refused or rate-limited query, not a
	// listing.
	dnsblErrorCode
)

// classifyDNSBLAnswer applies dnsblAnswerKind's rules to one query's
// results.
//
// RFC 5782 §2.1 defines a listing as an A record in 127.0.0.0/8. This file
// used to treat ANY successful LookupIPAddr as a listing, discarding the
// addresses entirely — but every major DNSBL provider reserves part of that
// same /8 for error replies, not listings: Spamhaus ZEN returns
// 127.255.255.254 for "query came from a public/open resolver",
// 127.255.255.252 for "unauthorised resolver", and 127.255.255.255 for
// "excessive queries — you are blocked". A deployment querying ZEN through a
// public resolver (a combination the config surface invites and
// Config.Validate accepts) got 127.255.255.254 for every single query under
// the old code — two configured zones meant two "listings" on every
// message, tripping rule 1's unconditional hard reject on every piece of
// inbound mail, silently, on a configuration that looked valid and logged
// as healthy. That was Finding C1 of the Phase 2b review.
//
// An address outside 127.0.0.0/8 entirely (an IPv6 AAAA, or an IPv4 address
// elsewhere) is not a listing either — RFC 5782 assigns it no meaning as
// one — and is not treated as an error, only as "nothing to report"; see
// dnsblNotListed's doc comment for why guessing at a punitive reading of an
// undefined answer shape would be its own mistake.
//
// A genuine listing among the returned addresses always wins over an
// error-code address also present in the same answer: providers are not
// expected to mix the two in one response, but if one ever did, the real
// listing is the signal worth keeping.
func classifyDNSBLAnswer(addrs []net.IPAddr) dnsblAnswerKind {
	sawErrorCode := false
	for _, a := range addrs {
		ip4 := a.IP.To4()
		if ip4 == nil || ip4[0] != 127 {
			continue
		}
		if ip4[1] == 255 && ip4[2] == 255 {
			sawErrorCode = true
			continue
		}
		return dnsblListed
	}
	if sawErrorCode {
		return dnsblErrorCode
	}
	return dnsblNotListed
}

// isNXDOMAIN reports whether err is a definitive negative DNS answer rather
// than a transport failure. wrapDNSErr deliberately leaves this shape
// untouched (see its doc comment), so it is checked directly here rather
// than through wrapDNSErr's dnsTransportError wrapper.
func isNXDOMAIN(err error) bool {
	var dnsErr *net.DNSError
	return errors.As(err, &dnsErr) && dnsErr.IsNotFound
}

// reverseIPQueryName builds the DNSBL query name for ip: the address
// reversed, ready to have ".<zone>" appended. It returns "" for a value
// that is neither a valid IPv4 nor a valid IPv6 address.
//
// IPv4 is reversed byte-wise (RFC 5782 §2): "1.2.3.4" becomes "4.3.2.1".
//
// IPv6 is reversed nibble-wise, following the same convention ip6.arpa
// reverse lookups use (RFC 3596 §2.5): each of the 32 hex nibbles of the
// address becomes its own dot-separated label, and the full 32-label list
// is reversed — not each byte's two nibbles swapped in place with byte
// order kept, and not the 16 bytes reversed while keeping each byte's own
// nibble order. Concretely: for byte i counting from the least significant
// (index 15) down to the most significant (index 0), the low nibble is
// emitted before the high nibble — reversing the full 32-nibble sequence
// swaps both byte order and, within each byte, nibble order at once.
//
// Getting this wrong produces a query name that is syntactically valid DNS
// but never matches any real blocklist record, so the failure mode is
// silent under-blocking, not a crash — the class of bug that manual testing
// against a live blocklist would not surface as obviously broken. See
// TestCheckDNSBL_IPv6ReversalIsNibbleWise, which pins the exact expected
// query name for a worked example independently verifiable against
// RFC 3596 §2.5.
func reverseIPQueryName(ip net.IP) string {
	if ip4 := ip.To4(); ip4 != nil {
		return fmt.Sprintf("%d.%d.%d.%d", ip4[3], ip4[2], ip4[1], ip4[0])
	}
	ip16 := ip.To16()
	if ip16 == nil {
		return ""
	}
	const hexDigits = "0123456789abcdef"
	labels := make([]string, 0, 32)
	for i := len(ip16) - 1; i >= 0; i-- {
		b := ip16[i]
		labels = append(labels, string(hexDigits[b&0x0f]), string(hexDigits[b>>4]))
	}
	return strings.Join(labels, ".")
}
