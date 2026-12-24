package verify

import (
	"context"
	"net"
	"sort"
	"testing"
)

// dnsblConfig returns a Config with DNSBL enabled and both zone lists set,
// leaving everything else at DefaultConfig's values. Individual tests
// override DNSBLZones/DNSBLDomainZones where a property calls for it.
func dnsblConfig(ipZones, domainZones []string) Config {
	cfg := DefaultConfig()
	cfg.EnableDNSBL = true
	cfg.DNSBLZones = ipZones
	cfg.DNSBLDomainZones = domainZones
	return cfg
}

// TestCheckDNSBL_IPv4ListedYieldsFailWithZone pins property 1: an IPv4
// address listed in one configured zone yields StatusFail, that zone named
// in Listings, and the query name is the address reversed byte-wise plus
// the zone — "1.2.3.4" in "zen.spamhaus.org" is
// "4.3.2.1.zen.spamhaus.org". Only an exact match on that query name
// produces the canned answer below, so a wrong reversal would leave the
// fake's ipAddr map unmatched and this test would see StatusPass instead.
func TestCheckDNSBL_IPv4ListedYieldsFailWithZone(t *testing.T) {
	f := &fakeResolver{
		ipAddr: map[string][]net.IPAddr{
			"4.3.2.1.zen.spamhaus.org": {{IP: net.ParseIP("127.0.0.2")}},
		},
	}
	cfg := dnsblConfig([]string{"zen.spamhaus.org"}, nil)
	in := Input{RemoteIP: net.ParseIP("1.2.3.4")}

	got := CheckDNSBL(context.Background(), f, cfg, in)

	if got.Status != StatusFail {
		t.Fatalf("Status = %q, want %q (Err: %q)", got.Status, StatusFail, got.Err)
	}
	if len(got.Listings) != 1 || got.Listings[0] != "zen.spamhaus.org" {
		t.Fatalf("Listings = %v, want [\"zen.spamhaus.org\"]", got.Listings)
	}
}

// TestCheckDNSBL_IPv6ReversalIsNibbleWise pins property 2: IPv6 reversal is
// nibble-wise, not byte-wise. The expected query name below is derived
// independently from RFC 3596 §2.5's worked example (address
// 4321:0000:0001:0002:0003:0004:0567:89ab reverses, under ip6.arpa, to
// "b.a.9.8.7.6.5.0.4.0.0.0.3.0.0.0.2.0.0.0.1.0.0.0.0.0.0.0.1.2.3.4.ip6.arpa"):
// the same 32-label reversal applies here, with the DNSBL zone appended
// instead of "ip6.arpa". Getting nibble-vs-byte reversal wrong produces a
// syntactically valid but never-matching query name — silent
// under-blocking — so this test pins the exact 32-label string rather than
// just checking *a* query was made.
func TestCheckDNSBL_IPv6ReversalIsNibbleWise(t *testing.T) {
	const wantQueryName = "b.a.9.8.7.6.5.0.4.0.0.0.3.0.0.0.2.0.0.0.1.0.0.0.0.0.0.0.1.2.3.4.dnsbl6.example"

	f := &fakeResolver{
		ipAddr: map[string][]net.IPAddr{
			wantQueryName: {{IP: net.ParseIP("127.0.0.2")}},
		},
	}
	cfg := dnsblConfig([]string{"dnsbl6.example"}, nil)
	in := Input{RemoteIP: net.ParseIP("4321:0000:0001:0002:0003:0004:0567:89ab")}

	got := CheckDNSBL(context.Background(), f, cfg, in)

	if got.Status != StatusFail {
		t.Fatalf("Status = %q, want %q (Err: %q) — query name likely reversed wrong", got.Status, StatusFail, got.Err)
	}
	if len(got.Listings) != 1 || got.Listings[0] != "dnsbl6.example" {
		t.Fatalf("Listings = %v, want [\"dnsbl6.example\"]", got.Listings)
	}
}

// TestCheckDNSBL_UnlistedYieldsPass pins property 3: an unlisted address
// (the fake has no canned answer, so the lookup fails with NXDOMAIN) yields
// StatusPass with no listings.
func TestCheckDNSBL_UnlistedYieldsPass(t *testing.T) {
	f := &fakeResolver{}
	cfg := dnsblConfig([]string{"zen.spamhaus.org"}, nil)
	in := Input{RemoteIP: net.ParseIP("203.0.113.9")}

	got := CheckDNSBL(context.Background(), f, cfg, in)

	if got.Status != StatusPass {
		t.Fatalf("Status = %q, want %q (Err: %q)", got.Status, StatusPass, got.Err)
	}
	if len(got.Listings) != 0 {
		t.Fatalf("Listings = %v, want none", got.Listings)
	}
}

// TestCheckDNSBL_MultipleZonesAllListed pins property 4: listings in
// multiple zones all appear in Listings, so Task 8 can count them. Zone
// names are deliberately out of alphabetical order in cfg to also exercise
// the deterministic-sort guarantee the concurrency section requires.
func TestCheckDNSBL_MultipleZonesAllListed(t *testing.T) {
	ip := "1.2.3.4"
	rev := "4.3.2.1"
	f := &fakeResolver{
		ipAddr: map[string][]net.IPAddr{
			rev + ".zzz.example": {{IP: net.ParseIP("127.0.0.2")}},
			rev + ".aaa.example": {{IP: net.ParseIP("127.0.0.4")}},
		},
	}
	cfg := dnsblConfig([]string{"zzz.example", "aaa.example", "unlisted.example"}, nil)
	in := Input{RemoteIP: net.ParseIP(ip)}

	got := CheckDNSBL(context.Background(), f, cfg, in)

	if got.Status != StatusFail {
		t.Fatalf("Status = %q, want %q (Err: %q)", got.Status, StatusFail, got.Err)
	}
	want := []string{"aaa.example", "zzz.example"}
	if len(got.Listings) != len(want) {
		t.Fatalf("Listings = %v, want %v", got.Listings, want)
	}
	if !sort.StringsAreSorted(got.Listings) {
		t.Fatalf("Listings = %v, not sorted — Task 8/table-driven tests need deterministic order", got.Listings)
	}
	for i, z := range want {
		if got.Listings[i] != z {
			t.Fatalf("Listings = %v, want %v", got.Listings, want)
		}
	}
}

// TestCheckDNSBL_PrivateOrLoopbackSourceSkipsOnlyIPZones pins property 5 as
// a *partial* exemption, not a full one: a private or loopback source
// address is never queried against the IP zones — blocklists never list
// RFC 1918 / loopback space, and sending that query at all would leak
// internal topology to the blocklist operator — but the domain-zone check
// is unaffected, because it queries the sender's domain (from MAIL
// FROM/HELO), information the client already disclosed in-band and that
// says nothing about this server's internal topology.
//
// This matters concretely for a deployment sitting behind a local relay:
// every inbound message arrives with the same private/loopback source
// address, so a *full* short-circuit there would silently zero out DNSBL's
// entire contribution for that whole deployment — including the
// domain-zone check, which would have worked and leaked nothing. The
// second subtest below is the one that catches exactly that regression.
func TestCheckDNSBL_PrivateOrLoopbackSourceSkipsOnlyIPZones(t *testing.T) {
	t.Run("only IP zones configured: zero queries, StatusNone", func(t *testing.T) {
		cases := []struct {
			name string
			ip   string
		}{
			{"IPv4 private (RFC 1918)", "10.1.2.3"},
			{"IPv4 loopback", "127.0.0.1"},
			{"IPv6 loopback", "::1"},
			{"IPv6 ULA (RFC 4193)", "fd00::1"},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				f := &fakeResolver{
					ipAddr: map[string][]net.IPAddr{
						// Even if a lookup somehow fired, this would make it
						// "listed" — proving the assertion below isn't passing
						// merely because the fake had nothing to match anyway.
						"3.2.1.10.zen.spamhaus.org": {{IP: net.ParseIP("127.0.0.2")}},
					},
				}
				cfg := dnsblConfig([]string{"zen.spamhaus.org"}, nil)
				in := Input{RemoteIP: net.ParseIP(tc.ip)}

				got := CheckDNSBL(context.Background(), f, cfg, in)

				if got.Status != StatusNone {
					t.Fatalf("Status = %q, want %q", got.Status, StatusNone)
				}
				if calls := f.calls.Load(); calls != 0 {
					t.Fatalf("resolver calls = %d, want 0 — private/loopback source must never hit an IP zone", calls)
				}
			})
		}
	})

	// This is the case a full short-circuit was silently dropping: a
	// private/loopback source with domain zones configured must still
	// consult them, and a listing found there must still be reported —
	// exactly what a relay-fronted deployment needs to keep working.
	t.Run("domain zones configured: one domain-zone query still runs, listing reported", func(t *testing.T) {
		f := &fakeResolver{
			ipAddr: map[string][]net.IPAddr{
				// Would make the IP zone "listed" too, if it were queried —
				// it must not be, since the source is private/loopback.
				"3.2.1.10.zen.spamhaus.org":     {{IP: net.ParseIP("127.0.0.2")}},
				"evil.example.dbl.spamhaus.org": {{IP: net.ParseIP("127.0.1.2")}},
			},
		}
		cfg := dnsblConfig([]string{"zen.spamhaus.org"}, []string{"dbl.spamhaus.org"})
		in := Input{
			RemoteIP: net.ParseIP("10.1.2.3"),
			MailFrom: "sender@evil.example",
		}

		got := CheckDNSBL(context.Background(), f, cfg, in)

		if got.Status != StatusFail {
			t.Fatalf("Status = %q, want %q (Err: %q)", got.Status, StatusFail, got.Err)
		}
		if len(got.Listings) != 1 || got.Listings[0] != "dbl.spamhaus.org" {
			t.Fatalf("Listings = %v, want [\"dbl.spamhaus.org\"] (only the domain zone, never the IP zone)", got.Listings)
		}
		if calls := f.calls.Load(); calls != 1 {
			t.Fatalf("resolver calls = %d, want 1 (the domain-zone lookup only)", calls)
		}
	})
}

// TestCheckDNSBL_OneZoneDownDoesNotBlockOthers pins property 6: a DNS
// failure yields StatusTempError, and a lookup failure for one zone does
// not prevent the others from being consulted. Both zones must be queried
// (the call counter proves it) even though one of them fails.
func TestCheckDNSBL_OneZoneDownDoesNotBlockOthers(t *testing.T) {
	rev := "4.3.2.1"
	f := &fakeResolver{
		tempFail: map[string]bool{rev + ".down.example": true},
	}
	cfg := dnsblConfig([]string{"down.example", "up.example"}, nil)
	in := Input{RemoteIP: net.ParseIP("1.2.3.4")}

	got := CheckDNSBL(context.Background(), f, cfg, in)

	if got.Status != StatusTempError {
		t.Fatalf("Status = %q, want %q (Err: %q)", got.Status, StatusTempError, got.Err)
	}
	if got.Err == "" {
		t.Fatalf("Err is empty, want a diagnostic message")
	}
	if calls := f.calls.Load(); calls != 2 {
		t.Fatalf("resolver calls = %d, want 2 — the working zone must still be consulted", calls)
	}
}

// TestCheckDNSBL_ListingWinsOverTempErrorFromOtherZone pins the priority
// this task's implementation chose for mixed results (an explicit design
// decision, not stated verbatim in the brief): a real listing from one zone
// must not be masked just because another configured zone is unreachable —
// otherwise property 6's "does not prevent the others from being
// consulted" would be worthless in practice, since the useful result (the
// listing) would be thrown away anyway.
func TestCheckDNSBL_ListingWinsOverTempErrorFromOtherZone(t *testing.T) {
	rev := "4.3.2.1"
	f := &fakeResolver{
		tempFail: map[string]bool{rev + ".down.example": true},
		ipAddr: map[string][]net.IPAddr{
			rev + ".up.example": {{IP: net.ParseIP("127.0.0.2")}},
		},
	}
	cfg := dnsblConfig([]string{"down.example", "up.example"}, nil)
	in := Input{RemoteIP: net.ParseIP("1.2.3.4")}

	got := CheckDNSBL(context.Background(), f, cfg, in)

	if got.Status != StatusFail {
		t.Fatalf("Status = %q, want %q (Err: %q)", got.Status, StatusFail, got.Err)
	}
	if len(got.Listings) != 1 || got.Listings[0] != "up.example" {
		t.Fatalf("Listings = %v, want [\"up.example\"]", got.Listings)
	}
}

// TestCheckDNSBL_SenderDomainCheckedAgainstDomainZones pins property 7: the
// sender's domain is checked against DNSBLDomainZones when configured, and
// its listings are merged into the same Listings slice as IP-zone hits —
// with, in this test, no IP zones configured at all, so any listing can only
// have come from the domain check.
func TestCheckDNSBL_SenderDomainCheckedAgainstDomainZones(t *testing.T) {
	f := &fakeResolver{
		ipAddr: map[string][]net.IPAddr{
			"evil.example.dbl.spamhaus.org": {{IP: net.ParseIP("127.0.1.2")}},
		},
	}
	cfg := dnsblConfig(nil, []string{"dbl.spamhaus.org"})
	in := Input{
		RemoteIP: net.ParseIP("203.0.113.9"), // not private/loopback, not listed anywhere
		MailFrom: "sender@evil.example",
	}

	got := CheckDNSBL(context.Background(), f, cfg, in)

	if got.Status != StatusFail {
		t.Fatalf("Status = %q, want %q (Err: %q)", got.Status, StatusFail, got.Err)
	}
	if len(got.Listings) != 1 || got.Listings[0] != "dbl.spamhaus.org" {
		t.Fatalf("Listings = %v, want [\"dbl.spamhaus.org\"]", got.Listings)
	}
}

// TestCheckDNSBL_DomainZoneFallsBackToHeloWhenNoMailFrom exercises property
// 7's domain resolution for a bounce (empty MailFrom, legal per Input's
// doc comment): the domain checked against DNSBLDomainZones falls back to
// HeloDomain, the same fallback CheckSPF uses (spfDomain).
func TestCheckDNSBL_DomainZoneFallsBackToHeloWhenNoMailFrom(t *testing.T) {
	f := &fakeResolver{
		ipAddr: map[string][]net.IPAddr{
			"helo.example.dbl.spamhaus.org": {{IP: net.ParseIP("127.0.1.2")}},
		},
	}
	cfg := dnsblConfig(nil, []string{"dbl.spamhaus.org"})
	in := Input{
		RemoteIP:   net.ParseIP("203.0.113.9"),
		MailFrom:   "",
		HeloDomain: "helo.example",
	}

	got := CheckDNSBL(context.Background(), f, cfg, in)

	if got.Status != StatusFail {
		t.Fatalf("Status = %q, want %q (Err: %q)", got.Status, StatusFail, got.Err)
	}
	if len(got.Listings) != 1 || got.Listings[0] != "dbl.spamhaus.org" {
		t.Fatalf("Listings = %v, want [\"dbl.spamhaus.org\"]", got.Listings)
	}
}

// TestCheckDNSBL_EmptyZoneListsDisableCorrespondingLookups pins property 8:
// empty zone lists disable the corresponding lookups entirely, with no DNS
// queries — checked independently for DNSBLZones and DNSBLDomainZones, and
// jointly for both empty at once.
func TestCheckDNSBL_EmptyZoneListsDisableCorrespondingLookups(t *testing.T) {
	t.Run("empty DNSBLZones skips IP lookups", func(t *testing.T) {
		f := &fakeResolver{}
		cfg := dnsblConfig(nil, []string{"dbl.spamhaus.org"})
		in := Input{RemoteIP: net.ParseIP("203.0.113.9"), MailFrom: "sender@clean.example"}

		got := CheckDNSBL(context.Background(), f, cfg, in)

		if got.Status != StatusPass {
			t.Fatalf("Status = %q, want %q (Err: %q)", got.Status, StatusPass, got.Err)
		}
		if calls := f.calls.Load(); calls != 1 {
			t.Fatalf("resolver calls = %d, want 1 (only the domain-zone lookup)", calls)
		}
	})

	t.Run("empty DNSBLDomainZones skips domain lookups", func(t *testing.T) {
		f := &fakeResolver{}
		cfg := dnsblConfig([]string{"zen.spamhaus.org"}, nil)
		in := Input{RemoteIP: net.ParseIP("203.0.113.9"), MailFrom: "sender@clean.example"}

		got := CheckDNSBL(context.Background(), f, cfg, in)

		if got.Status != StatusPass {
			t.Fatalf("Status = %q, want %q (Err: %q)", got.Status, StatusPass, got.Err)
		}
		if calls := f.calls.Load(); calls != 1 {
			t.Fatalf("resolver calls = %d, want 1 (only the IP-zone lookup)", calls)
		}
	})

	t.Run("both empty makes no queries at all", func(t *testing.T) {
		f := &fakeResolver{}
		cfg := dnsblConfig(nil, nil)
		in := Input{RemoteIP: net.ParseIP("203.0.113.9"), MailFrom: "sender@clean.example"}

		got := CheckDNSBL(context.Background(), f, cfg, in)

		if got.Status != StatusPass {
			t.Fatalf("Status = %q, want %q (Err: %q)", got.Status, StatusPass, got.Err)
		}
		if len(got.Listings) != 0 {
			t.Fatalf("Listings = %v, want none", got.Listings)
		}
		if calls := f.calls.Load(); calls != 0 {
			t.Fatalf("resolver calls = %d, want 0", calls)
		}
	})
}

// TestCheckDNSBL_ErrorCodeAnswerIsNotAListing pins Finding C1 of the Phase
// 2b review: a provider's error-code reply (127.255.255.0/24 — Spamhaus ZEN
// documents 127.255.255.254 explicitly as "query came from a public/open
// resolver") must NOT be counted as a listing, unlike an ordinary listing
// answer such as 127.0.0.2. Before the fix, this file discarded the
// returned address entirely and treated any successful LookupIPAddr as a
// listing — so this exact reply, the provider refusing to answer at all,
// silently became "this sender is listed" on every message. This test is
// deliberately structured so that reverting the address check (treating any
// err == nil as a listing again) makes it fail: Status must be
// StatusTempError, not StatusFail, and Listings must be empty.
func TestCheckDNSBL_ErrorCodeAnswerIsNotAListing(t *testing.T) {
	f := &fakeResolver{
		ipAddr: map[string][]net.IPAddr{
			"4.3.2.1.zen.spamhaus.org": {{IP: net.ParseIP("127.255.255.254")}},
		},
	}
	cfg := dnsblConfig([]string{"zen.spamhaus.org"}, nil)
	in := Input{RemoteIP: net.ParseIP("1.2.3.4")}

	got := CheckDNSBL(context.Background(), f, cfg, in)

	if got.Status != StatusTempError {
		t.Fatalf("Status = %q, want %q — a 127.255.255.254 answer is the provider refusing the query, not a listing", got.Status, StatusTempError)
	}
	if len(got.Listings) != 0 {
		t.Fatalf("Listings = %v, want none — an error-code answer must never be reported as a listing", got.Listings)
	}
	if got.Err == "" {
		t.Fatalf("Err is empty, want a diagnostic naming the zone — this is the one case an operator urgently needs to see")
	}
}

// TestCheckDNSBL_AnswerOutsideDNSBLSpaceIsNeitherListingNorError pins the
// third leaf of classifyDNSBLAnswer: an address entirely outside
// 127.0.0.0/8 carries no meaning RFC 5782 defines at all, and is read as
// "nothing to report" — the same as NXDOMAIN — rather than guessed at as
// either a listing or an error.
func TestCheckDNSBL_AnswerOutsideDNSBLSpaceIsNeitherListingNorError(t *testing.T) {
	f := &fakeResolver{
		ipAddr: map[string][]net.IPAddr{
			"4.3.2.1.zen.spamhaus.org": {{IP: net.ParseIP("203.0.113.9")}},
		},
	}
	cfg := dnsblConfig([]string{"zen.spamhaus.org"}, nil)
	in := Input{RemoteIP: net.ParseIP("1.2.3.4")}

	got := CheckDNSBL(context.Background(), f, cfg, in)

	if got.Status != StatusPass {
		t.Fatalf("Status = %q, want %q — an answer outside 127.0.0.0/8 is neither a listing nor an error", got.Status, StatusPass)
	}
	if len(got.Listings) != 0 {
		t.Fatalf("Listings = %v, want none", got.Listings)
	}
}

// TestCheckDNSBL_DuplicateZoneNameAcrossIPAndDomainListsIsCompacted pins the
// slices.Compact addition: the same zone name configured in both
// DNSBLZones and DNSBLDomainZones, both listing the same message, must
// appear exactly once in Listings — otherwise it would double-count toward
// rule 1's DNSBLRejectAt threshold and toward computeScore's
// 4*len(Listings) contribution for what is really one signal.
func TestCheckDNSBL_DuplicateZoneNameAcrossIPAndDomainListsIsCompacted(t *testing.T) {
	rev := "4.3.2.1"
	f := &fakeResolver{
		ipAddr: map[string][]net.IPAddr{
			rev + ".dbl.example":       {{IP: net.ParseIP("127.0.0.2")}},
			"evil.example.dbl.example": {{IP: net.ParseIP("127.0.0.4")}},
		},
	}
	cfg := dnsblConfig([]string{"dbl.example"}, []string{"dbl.example"})
	in := Input{RemoteIP: net.ParseIP("1.2.3.4"), MailFrom: "sender@evil.example"}

	got := CheckDNSBL(context.Background(), f, cfg, in)

	if got.Status != StatusFail {
		t.Fatalf("Status = %q, want %q (Err: %q)", got.Status, StatusFail, got.Err)
	}
	if len(got.Listings) != 1 || got.Listings[0] != "dbl.example" {
		t.Fatalf("Listings = %v, want [\"dbl.example\"] exactly once, not once per configured list it appeared in", got.Listings)
	}
}

// TestCheckDNSBL_DomainZoneQueryNameIsNormalised pins Finding M2 of the
// Phase 2b review: the domain-zone query name must be normalised the same
// way aligned() (dmarc.go) normalises a domain before comparing — lowercase,
// trailing dot trimmed. Without it, "MAIL FROM:<a@EXAMPLE.COM.>" builds the
// query name "EXAMPLE.COM..dbl.zone" (an empty label from the untrimmed
// dot), which can never match a real record. The fake's canned answer is
// keyed by the normalised name; a query built any other way leaves it
// unmatched and this test would see StatusPass instead of StatusFail.
func TestCheckDNSBL_DomainZoneQueryNameIsNormalised(t *testing.T) {
	f := &fakeResolver{
		ipAddr: map[string][]net.IPAddr{
			"example.com.dbl.spamhaus.org": {{IP: net.ParseIP("127.0.1.2")}},
		},
	}
	cfg := dnsblConfig(nil, []string{"dbl.spamhaus.org"})
	in := Input{
		RemoteIP: net.ParseIP("203.0.113.9"),
		MailFrom: "a@EXAMPLE.COM.",
	}

	got := CheckDNSBL(context.Background(), f, cfg, in)

	if got.Status != StatusFail {
		t.Fatalf("Status = %q, want %q (Err: %q) — query name likely built without lowercasing/trimming the trailing dot", got.Status, StatusFail, got.Err)
	}
	if len(got.Listings) != 1 || got.Listings[0] != "dbl.spamhaus.org" {
		t.Fatalf("Listings = %v, want [\"dbl.spamhaus.org\"]", got.Listings)
	}
}

// TestCheckDNSBL_DisabledYieldsNoneWithNoQuery pins property 9:
// Config.EnableDNSBL == false yields StatusNone with no DNS query at all,
// even when zones are configured and the source address would otherwise be
// queried.
func TestCheckDNSBL_DisabledYieldsNoneWithNoQuery(t *testing.T) {
	f := &fakeResolver{
		ipAddr: map[string][]net.IPAddr{
			"4.3.2.1.zen.spamhaus.org": {{IP: net.ParseIP("127.0.0.2")}},
		},
	}
	cfg := dnsblConfig([]string{"zen.spamhaus.org"}, []string{"dbl.spamhaus.org"})
	cfg.EnableDNSBL = false
	in := Input{RemoteIP: net.ParseIP("1.2.3.4"), MailFrom: "sender@evil.example"}

	got := CheckDNSBL(context.Background(), f, cfg, in)

	if got.Status != StatusNone {
		t.Fatalf("Status = %q, want %q", got.Status, StatusNone)
	}
	if calls := f.calls.Load(); calls != 0 {
		t.Fatalf("resolver calls = %d, want 0", calls)
	}
}
