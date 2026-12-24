package verify

import (
	"context"
	"fmt"
	"net"
	"testing"
)

// TestCheckSPF_AuthorizedIPPasses pins property 1: a sender IP the domain's
// SPF record authorises yields StatusPass.
func TestCheckSPF_AuthorizedIPPasses(t *testing.T) {
	f := &fakeResolver{
		txt: map[string][]string{
			"example.com": {"v=spf1 ip4:192.0.2.1 -all"},
		},
	}
	in := Input{
		RemoteIP:   net.ParseIP("192.0.2.1"),
		HeloDomain: "mail.example.com",
		MailFrom:   "sender@example.com",
	}

	got := CheckSPF(context.Background(), f, DefaultConfig(), in)

	if got.Status != StatusPass {
		t.Fatalf("Status = %q, want %q (Err: %q)", got.Status, StatusPass, got.Err)
	}
	if got.Domain != "example.com" {
		t.Fatalf("Domain = %q, want %q", got.Domain, "example.com")
	}
}

// TestCheckSPF_UnauthorizedIPStatusByQualifier pins property 2: an
// unauthorised IP resolves to the status matching the record's "all"
// qualifier — -all/fail, ~all/softfail, ?all/neutral.
func TestCheckSPF_UnauthorizedIPStatusByQualifier(t *testing.T) {
	cases := []struct {
		name   string
		domain string
		record string
		want   Status
	}{
		{"hard fail", "fail.example", "v=spf1 ip4:203.0.113.1 -all", StatusFail},
		{"soft fail", "soft.example", "v=spf1 ip4:203.0.113.1 ~all", StatusSoftFail},
		{"neutral", "neutral.example", "v=spf1 ip4:203.0.113.1 ?all", StatusNeutral},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := &fakeResolver{
				txt: map[string][]string{tc.domain: {tc.record}},
			}
			in := Input{
				// Not the ip4 the record authorises.
				RemoteIP:   net.ParseIP("192.0.2.9"),
				HeloDomain: "mail." + tc.domain,
				MailFrom:   "sender@" + tc.domain,
			}

			got := CheckSPF(context.Background(), f, DefaultConfig(), in)

			if got.Status != tc.want {
				t.Fatalf("Status = %q, want %q (Err: %q)", got.Status, tc.want, got.Err)
			}
		})
	}
}

// TestCheckSPF_NoRecordYieldsNone pins property 3: a domain that publishes no
// SPF record (present in DNS, but no "v=spf1" TXT line) yields StatusNone.
func TestCheckSPF_NoRecordYieldsNone(t *testing.T) {
	f := &fakeResolver{
		txt: map[string][]string{
			// The domain exists and answers TXT queries, it just doesn't
			// publish an SPF policy.
			"none.example": {},
		},
	}
	in := Input{
		RemoteIP:   net.ParseIP("192.0.2.1"),
		HeloDomain: "mail.none.example",
		MailFrom:   "sender@none.example",
	}

	got := CheckSPF(context.Background(), f, DefaultConfig(), in)

	if got.Status != StatusNone {
		t.Fatalf("Status = %q, want %q (Err: %q)", got.Status, StatusNone, got.Err)
	}
}

// TestCheckSPF_DNSFailureYieldsTempErrorNeverFail pins property 4: a
// transient DNS failure while fetching the domain's SPF record yields
// StatusTempError, never StatusFail. Treating a resolver outage as a
// forgery would turn an infrastructure problem into a mail outage.
func TestCheckSPF_DNSFailureYieldsTempErrorNeverFail(t *testing.T) {
	f := &fakeResolver{
		tempFail: map[string]bool{"broken.example": true},
	}
	in := Input{
		RemoteIP:   net.ParseIP("192.0.2.1"),
		HeloDomain: "mail.broken.example",
		MailFrom:   "sender@broken.example",
	}

	got := CheckSPF(context.Background(), f, DefaultConfig(), in)

	if got.Status == StatusFail {
		t.Fatalf("Status = %q, a DNS outage must never be reported as Fail", got.Status)
	}
	if got.Status != StatusTempError {
		t.Fatalf("Status = %q, want %q (Err: %q)", got.Status, StatusTempError, got.Err)
	}
}

// TestCheckSPF_EmptyMailFromUsesHeloDomain pins property 5: an empty
// MailFrom — a bounce, MAIL FROM:<> — is checked against the HELO domain per
// RFC 7208 §2.3, and does not error. Bounces are legitimate and common;
// treating one as a failure would reject every bounce message on the
// internet.
func TestCheckSPF_EmptyMailFromUsesHeloDomain(t *testing.T) {
	f := &fakeResolver{
		txt: map[string][]string{
			"bounce.example": {"v=spf1 ip4:192.0.2.1 -all"},
		},
	}
	in := Input{
		RemoteIP:   net.ParseIP("192.0.2.1"),
		HeloDomain: "bounce.example",
		MailFrom:   "",
	}

	got := CheckSPF(context.Background(), f, DefaultConfig(), in)

	if got.Status != StatusPass {
		t.Fatalf("Status = %q, want %q (Err: %q)", got.Status, StatusPass, got.Err)
	}
	if got.Domain != "bounce.example" {
		t.Fatalf("Domain = %q, want %q (the HELO domain)", got.Domain, "bounce.example")
	}
}

// TestCheckSPF_LookupBudgetEnforced pins property 6: the RFC's 10-lookup
// budget is enforced. A record with many sibling include: terms must not
// cause more than the budgeted number of DNS lookups — this is the
// library's job (blitiri.com.ar/go/spf enforces it internally), and this
// test exists to prove we did not disable it, e.g. via
// spf.OverrideLookupLimit.
func TestCheckSPF_LookupBudgetEnforced(t *testing.T) {
	txt := map[string][]string{}

	// amp.example's own record carries 20 sibling include: terms. Each
	// sibling's record is a single "-all" with no further mechanisms, so
	// each include consumes exactly one DNS lookup of its own. The default
	// budget is 10 RFC-counted mechanisms; the library allows the 11th
	// through before it trips (its limit check is ">", not ">="), so at
	// most 11 sibling lookups plus the one lookup for amp.example's own
	// record should ever be issued, however many siblings the record lists.
	record := "v=spf1"
	const siblings = 20
	for i := 0; i < siblings; i++ {
		domain := fmt.Sprintf("sib%d.example", i)
		record += " include:" + domain
		txt[domain] = []string{"v=spf1 -all"}
	}
	record += " -all"
	txt["amp.example"] = []string{record}

	f := &fakeResolver{txt: txt}
	in := Input{
		RemoteIP:   net.ParseIP("192.0.2.1"), // matches none of the siblings
		HeloDomain: "mail.amp.example",
		MailFrom:   "sender@amp.example",
	}

	got := CheckSPF(context.Background(), f, DefaultConfig(), in)

	if got.Status != StatusPermError {
		t.Fatalf("Status = %q, want %q (Err: %q)", got.Status, StatusPermError, got.Err)
	}
	// Assert a bound, not the exact count: the RFC budget is 10, the library
	// lets one extra mechanism through before it trips (so at most 11
	// sibling lookups), and 1 more lookup fetches amp.example's own record —
	// a low-teens ceiling. A disabled or raised budget would instead work
	// through all 20 listed siblings (21 lookups total), so this bound
	// still cleanly separates "enforced" from "disabled" without pinning the
	// test to the library's exact internal increment order, which could
	// shift in a future point release without any change to RFC compliance.
	if calls := f.calls.Load(); calls > 13 {
		t.Fatalf("calls = %d, want <= 13 (out of %d siblings listed) — the lookup budget was not enforced", calls, siblings)
	}
}

// TestCheckSPF_DisabledSkipsDNS pins property 7: Config.EnableSPF == false
// yields StatusNone without issuing any DNS query at all.
func TestCheckSPF_DisabledSkipsDNS(t *testing.T) {
	f := &fakeResolver{
		txt: map[string][]string{
			"example.com": {"v=spf1 ip4:192.0.2.1 -all"},
		},
	}
	cfg := DefaultConfig()
	cfg.EnableSPF = false
	in := Input{
		RemoteIP:   net.ParseIP("192.0.2.1"),
		HeloDomain: "mail.example.com",
		MailFrom:   "sender@example.com",
	}

	got := CheckSPF(context.Background(), f, cfg, in)

	if got.Status != StatusNone {
		t.Fatalf("Status = %q, want %q", got.Status, StatusNone)
	}
	if calls := f.calls.Load(); calls != 0 {
		t.Fatalf("calls = %d, want 0: EnableSPF=false must not query DNS", calls)
	}
}

// TestCheckSPF_DomainFieldNamesEvaluatedDomain pins property 8: the result's
// Domain field names the domain whose policy was evaluated — the MailFrom
// domain when one is present, distinct from the HELO domain used to send the
// envelope.
func TestCheckSPF_DomainFieldNamesEvaluatedDomain(t *testing.T) {
	f := &fakeResolver{
		txt: map[string][]string{
			"sender-domain.example": {"v=spf1 ip4:192.0.2.1 -all"},
		},
	}
	in := Input{
		RemoteIP:   net.ParseIP("192.0.2.1"),
		HeloDomain: "helo-domain.example",
		MailFrom:   "user@sender-domain.example",
	}

	got := CheckSPF(context.Background(), f, DefaultConfig(), in)

	if got.Status != StatusPass {
		t.Fatalf("Status = %q, want %q (Err: %q)", got.Status, StatusPass, got.Err)
	}
	if got.Domain != "sender-domain.example" {
		t.Fatalf("Domain = %q, want %q (the MailFrom domain, not HELO)", got.Domain, "sender-domain.example")
	}
}
