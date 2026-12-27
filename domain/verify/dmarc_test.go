package verify

import (
	"context"
	"errors"
	"net"
	"strings"
	"testing"
)

// rawMessage builds a minimal RFC822 message with the given From header
// value, for tests that only care about what CheckDMARC extracts from it.
func rawMessage(t *testing.T, from string) []byte {
	t.Helper()
	msg := "From: " + from + "\r\n" +
		"To: recipient@example.net\r\n" +
		"Subject: test\r\n" +
		"Date: Mon, 02 Jan 2006 15:04:05 -0700\r\n" +
		"\r\n" +
		"body\r\n"
	return []byte(msg)
}

// rawMessageNoFrom builds a message with no From header at all.
func rawMessageNoFrom() []byte {
	return []byte("To: recipient@example.net\r\n" +
		"Subject: test\r\n" +
		"\r\n" +
		"body\r\n")
}

// rawMessageTwoFromHeaders builds a message with two separate "From:" header
// lines — as opposed to rawMessage's single header, which can itself carry
// more than one mailbox if the caller passes a comma-separated value.
func rawMessageTwoFromHeaders(first, second string) []byte {
	return []byte("From: " + first + "\r\n" +
		"From: " + second + "\r\n" +
		"To: recipient@example.net\r\n" +
		"Subject: test\r\n" +
		"\r\n" +
		"body\r\n")
}

// TestCheckDMARC_NoRecordYieldsNone pins that a domain publishing no
// DMARC record yields StatusNone with an empty Policy. dmarc.ErrNoPolicy is
// the signal, and it must not be mistaken for a failure — most domains on
// the internet publish no DMARC record at all.
func TestCheckDMARC_NoRecordYieldsNone(t *testing.T) {
	f := &fakeResolver{txt: map[string][]string{}}
	in := Input{Raw: rawMessage(t, "sender@none.example")}

	got := CheckDMARC(context.Background(), f, DefaultConfig(), in, SPFResult{}, DKIMResult{})

	if got.Status != StatusNone {
		t.Fatalf("Status = %q, want %q (Err: %q)", got.Status, StatusNone, got.Err)
	}
	if got.Policy != "" {
		t.Fatalf("Policy = %q, want empty", got.Policy)
	}
}

// TestCheckDMARC_PassesWhenSPFAligned pins the SPF leg: SPF passes and the
// SPF domain aligns with the From domain yields StatusPass, SPFAligned true.
func TestCheckDMARC_PassesWhenSPFAligned(t *testing.T) {
	f := &fakeResolver{
		txt: map[string][]string{
			"_dmarc.example.com": {"v=DMARC1; p=reject"},
		},
	}
	in := Input{Raw: rawMessage(t, "sender@example.com")}
	spf := SPFResult{Status: StatusPass, Domain: "example.com"}
	dkim := DKIMResult{Status: StatusNone}

	got := CheckDMARC(context.Background(), f, DefaultConfig(), in, spf, dkim)

	if got.Status != StatusPass {
		t.Fatalf("Status = %q, want %q (Err: %q)", got.Status, StatusPass, got.Err)
	}
	if !got.SPFAligned {
		t.Fatalf("SPFAligned = false, want true")
	}
	if got.DKIMAligned {
		t.Fatalf("DKIMAligned = true, want false (no DKIM signature was provided)")
	}
	if got.Policy != "reject" {
		t.Fatalf("Policy = %q, want %q", got.Policy, "reject")
	}
}

// TestCheckDMARC_PassesWhenDKIMAligned pins the DKIM leg: DKIM passes with a
// signature whose domain aligns yields StatusPass, DKIMAligned true.
func TestCheckDMARC_PassesWhenDKIMAligned(t *testing.T) {
	f := &fakeResolver{
		txt: map[string][]string{
			"_dmarc.example.com": {"v=DMARC1; p=reject"},
		},
	}
	in := Input{Raw: rawMessage(t, "sender@example.com")}
	spf := SPFResult{Status: StatusFail, Domain: "elsewhere.example"}
	dkim := DKIMResult{
		Status:     StatusPass,
		Signatures: []DKIMSignature{{Domain: "example.com", Status: StatusPass}},
	}

	got := CheckDMARC(context.Background(), f, DefaultConfig(), in, spf, dkim)

	if got.Status != StatusPass {
		t.Fatalf("Status = %q, want %q (Err: %q)", got.Status, StatusPass, got.Err)
	}
	if !got.DKIMAligned {
		t.Fatalf("DKIMAligned = false, want true")
	}
	if got.SPFAligned {
		t.Fatalf("SPFAligned = true, want false (SPF domain does not align)")
	}
}

// TestCheckDMARC_PassesWhenEitherAligns_NotBoth pins the single
// most commonly mis-implemented DMARC rule: DMARC passes when *either*
// identifier aligns, not both. An aligned, passing SPF is sufficient on its
// own; so is one aligned, passing DKIM signature.
func TestCheckDMARC_PassesWhenEitherAligns_NotBoth(t *testing.T) {
	f := &fakeResolver{
		txt: map[string][]string{
			"_dmarc.example.com": {"v=DMARC1; p=reject"},
		},
	}

	t.Run("SPF aligned, DKIM present but not aligned", func(t *testing.T) {
		in := Input{Raw: rawMessage(t, "sender@example.com")}
		spf := SPFResult{Status: StatusPass, Domain: "example.com"}
		dkim := DKIMResult{
			Status:     StatusPass,
			Signatures: []DKIMSignature{{Domain: "other.example", Status: StatusPass}},
		}

		got := CheckDMARC(context.Background(), f, DefaultConfig(), in, spf, dkim)

		if got.Status != StatusPass {
			t.Fatalf("Status = %q, want %q — SPF alone should be sufficient", got.Status, StatusPass)
		}
		if !got.SPFAligned || got.DKIMAligned {
			t.Fatalf("SPFAligned = %v, DKIMAligned = %v, want true, false", got.SPFAligned, got.DKIMAligned)
		}
	})

	t.Run("DKIM aligned, SPF present but not aligned", func(t *testing.T) {
		in := Input{Raw: rawMessage(t, "sender@example.com")}
		spf := SPFResult{Status: StatusPass, Domain: "other.example"}
		dkim := DKIMResult{
			Status:     StatusPass,
			Signatures: []DKIMSignature{{Domain: "example.com", Status: StatusPass}},
		}

		got := CheckDMARC(context.Background(), f, DefaultConfig(), in, spf, dkim)

		if got.Status != StatusPass {
			t.Fatalf("Status = %q, want %q — DKIM alone should be sufficient", got.Status, StatusPass)
		}
		if got.SPFAligned || !got.DKIMAligned {
			t.Fatalf("SPFAligned = %v, DKIMAligned = %v, want false, true", got.SPFAligned, got.DKIMAligned)
		}
	})
}

// TestCheckDMARC_AlignedButFailedSignatureDoesNotPass pins the guard that
// makes the "either identifier aligns" rule safe rather than a forgery
// hole: an identifier only counts if it both PASSED *and* aligns — an
// aligned domain whose SPF hard-failed, or whose DKIM signature didn't
// cryptographically verify, must not count. Without the `Status ==
// StatusPass &&` half of each guard, an attacker who attaches a `d=` domain
// that aligns but doesn't verify (or spoofs an envelope sender at an
// aligned domain whose SPF hard-fails) would get DMARC to report Pass for
// that domain. Every other test in this file that supplies a failing
// signature/SPF result also makes it non-aligning, and every aligning one
// is also passing — so this is the only test that isolates the conjunction
// and would catch either guard being dropped.
func TestCheckDMARC_AlignedButFailedSignatureDoesNotPass(t *testing.T) {
	f := &fakeResolver{
		txt: map[string][]string{
			"_dmarc.example.com": {"v=DMARC1; p=reject"},
		},
	}

	t.Run("DKIM aligned but failed", func(t *testing.T) {
		in := Input{Raw: rawMessage(t, "sender@example.com")}
		spf := SPFResult{Status: StatusNone}
		dkim := DKIMResult{
			Status:     StatusFail,
			Signatures: []DKIMSignature{{Domain: "example.com", Status: StatusFail}},
		}

		got := CheckDMARC(context.Background(), f, DefaultConfig(), in, spf, dkim)

		if got.DKIMAligned {
			t.Fatalf("DKIMAligned = true, want false: the signature aligned but did not verify")
		}
		if got.Status != StatusFail {
			t.Fatalf("Status = %q, want %q (Err: %q)", got.Status, StatusFail, got.Err)
		}
	})

	t.Run("SPF aligned but failed", func(t *testing.T) {
		in := Input{Raw: rawMessage(t, "sender@example.com")}
		spf := SPFResult{Status: StatusFail, Domain: "example.com"}
		dkim := DKIMResult{Status: StatusNone}

		got := CheckDMARC(context.Background(), f, DefaultConfig(), in, spf, dkim)

		if got.SPFAligned {
			t.Fatalf("SPFAligned = true, want false: the domain aligned but SPF hard-failed")
		}
		if got.Status != StatusFail {
			t.Fatalf("Status = %q, want %q (Err: %q)", got.Status, StatusFail, got.Err)
		}
	})
}

// TestCheckDMARC_NeitherAlignedFails pins the failing case: both identifiers
// fail to align yields StatusFail, with Policy reflecting the published p=.
func TestCheckDMARC_NeitherAlignedFails(t *testing.T) {
	f := &fakeResolver{
		txt: map[string][]string{
			"_dmarc.example.com": {"v=DMARC1; p=quarantine"},
		},
	}
	in := Input{Raw: rawMessage(t, "sender@example.com")}
	spf := SPFResult{Status: StatusFail, Domain: "elsewhere.example"}
	dkim := DKIMResult{
		Status:     StatusFail,
		Signatures: []DKIMSignature{{Domain: "elsewhere.example", Status: StatusFail}},
	}

	got := CheckDMARC(context.Background(), f, DefaultConfig(), in, spf, dkim)

	if got.Status != StatusFail {
		t.Fatalf("Status = %q, want %q (Err: %q)", got.Status, StatusFail, got.Err)
	}
	if got.SPFAligned || got.DKIMAligned {
		t.Fatalf("SPFAligned = %v, DKIMAligned = %v, want false, false", got.SPFAligned, got.DKIMAligned)
	}
	if got.Policy != "quarantine" {
		t.Fatalf("Policy = %q, want %q", got.Policy, "quarantine")
	}
}

// TestCheckDMARC_RelaxedAlignmentMatchesOrganisationalDomain pins the
// relaxed alignment mode: relaxed alignment (aspf=r, the default) matches on
// the organisational domain, so "mail.example.com" aligns with
// "example.com".
func TestCheckDMARC_RelaxedAlignmentMatchesOrganisationalDomain(t *testing.T) {
	f := &fakeResolver{
		txt: map[string][]string{
			// No adkim/aspf tags: the library defaults both to relaxed.
			"_dmarc.example.com": {"v=DMARC1; p=reject"},
		},
	}
	in := Input{Raw: rawMessage(t, "sender@example.com")}
	spf := SPFResult{Status: StatusPass, Domain: "mail.example.com"}
	dkim := DKIMResult{Status: StatusNone}

	got := CheckDMARC(context.Background(), f, DefaultConfig(), in, spf, dkim)

	if got.Status != StatusPass {
		t.Fatalf("Status = %q, want %q — mail.example.com should align with example.com under relaxed mode (Err: %q)", got.Status, StatusPass, got.Err)
	}
	if !got.SPFAligned {
		t.Fatalf("SPFAligned = false, want true")
	}
}

// TestCheckDMARC_StrictAlignmentRequiresExactMatch pins the strict
// alignment mode: strict alignment (aspf=s) rejects the same
// "mail.example.com" vs "example.com" case that relaxed accepts.
func TestCheckDMARC_StrictAlignmentRequiresExactMatch(t *testing.T) {
	f := &fakeResolver{
		txt: map[string][]string{
			"_dmarc.example.com": {"v=DMARC1; p=reject; aspf=s"},
		},
	}
	in := Input{Raw: rawMessage(t, "sender@example.com")}
	spf := SPFResult{Status: StatusPass, Domain: "mail.example.com"}
	dkim := DKIMResult{Status: StatusNone}

	got := CheckDMARC(context.Background(), f, DefaultConfig(), in, spf, dkim)

	if got.SPFAligned {
		t.Fatalf("SPFAligned = true, want false: aspf=s must reject mail.example.com vs example.com")
	}
	if got.Status != StatusFail {
		t.Fatalf("Status = %q, want %q (Err: %q)", got.Status, StatusFail, got.Err)
	}
}

// TestCheckDMARC_StrictDKIMAlignmentRequiresExactMatch mirrors
// TestCheckDMARC_StrictAlignmentRequiresExactMatch for adkim=s rather than
// aspf=s. Strict alignment is a per-identifier setting (Record has separate
// DKIMAlignment and SPFAlignment fields), and nothing else in this file
// supplies a DKIM signature under adkim=s — a copy-paste bug that read
// rec.SPFAlignment instead of rec.DKIMAlignment in the DKIM alignment loop
// would pass the whole suite without this test, because the aspf=s test's
// DKIMResult carries no signatures at all.
func TestCheckDMARC_StrictDKIMAlignmentRequiresExactMatch(t *testing.T) {
	f := &fakeResolver{
		txt: map[string][]string{
			"_dmarc.example.com": {"v=DMARC1; p=reject; adkim=s"},
		},
	}
	in := Input{Raw: rawMessage(t, "sender@example.com")}
	dkim := DKIMResult{
		Status:     StatusPass,
		Signatures: []DKIMSignature{{Domain: "mail.example.com", Status: StatusPass}},
	}

	got := CheckDMARC(context.Background(), f, DefaultConfig(), in, SPFResult{}, dkim)

	if got.DKIMAligned {
		t.Fatalf("DKIMAligned = true, want false: adkim=s must reject mail.example.com vs example.com")
	}
	if got.Status != StatusFail {
		t.Fatalf("Status = %q, want %q (Err: %q)", got.Status, StatusFail, got.Err)
	}
}

// TestCheckDMARC_NilPercentDefaultsTo100 pins that a record omitting
// pct yields Percent 100. Record.Percent is a *int and nil when pct is
// absent — dereferencing it blindly would panic on most real records.
func TestCheckDMARC_NilPercentDefaultsTo100(t *testing.T) {
	f := &fakeResolver{
		txt: map[string][]string{
			// No pct= tag at all.
			"_dmarc.example.com": {"v=DMARC1; p=reject"},
		},
	}
	in := Input{Raw: rawMessage(t, "sender@example.com")}

	got := CheckDMARC(context.Background(), f, DefaultConfig(), in, SPFResult{}, DKIMResult{})

	if got.Percent != 100 {
		t.Fatalf("Percent = %d, want 100 (Err: %q)", got.Percent, got.Err)
	}
}

// TestCheckDMARC_ExplicitPercentIsPreserved is the companion to the nil case
// above: when pct is present, its value is used rather than always 100.
func TestCheckDMARC_ExplicitPercentIsPreserved(t *testing.T) {
	f := &fakeResolver{
		txt: map[string][]string{
			"_dmarc.example.com": {"v=DMARC1; p=reject; pct=42"},
		},
	}
	in := Input{Raw: rawMessage(t, "sender@example.com")}

	got := CheckDMARC(context.Background(), f, DefaultConfig(), in, SPFResult{}, DKIMResult{})

	if got.Percent != 42 {
		t.Fatalf("Percent = %d, want 42 (Err: %q)", got.Percent, got.Err)
	}
}

// TestCheckDMARC_SubdomainInheritsOrganisationalPolicy pins that a
// subdomain with no DMARC record of its own inherits the organisational
// domain's policy, using sp= when present and falling back to p= otherwise.
func TestCheckDMARC_SubdomainInheritsOrganisationalPolicy(t *testing.T) {
	t.Run("uses sp when present", func(t *testing.T) {
		f := &fakeResolver{
			txt: map[string][]string{
				// mail.example.com has no record of its own; example.com does.
				"_dmarc.example.com": {"v=DMARC1; p=reject; sp=quarantine"},
			},
		}
		in := Input{Raw: rawMessage(t, "sender@mail.example.com")}

		got := CheckDMARC(context.Background(), f, DefaultConfig(), in, SPFResult{}, DKIMResult{})

		// Neither SPF nor DKIM was supplied, so alignment can't pass; what
		// matters here is the resolved Policy, not Status.
		if got.Policy != "quarantine" {
			t.Fatalf("Policy = %q, want %q (the sp= value) (Err: %q)", got.Policy, "quarantine", got.Err)
		}
	})

	t.Run("falls back to p when sp is absent", func(t *testing.T) {
		f := &fakeResolver{
			txt: map[string][]string{
				"_dmarc.example.com": {"v=DMARC1; p=reject"},
			},
		}
		in := Input{Raw: rawMessage(t, "sender@mail.example.com")}

		got := CheckDMARC(context.Background(), f, DefaultConfig(), in, SPFResult{}, DKIMResult{})

		if got.Policy != "reject" {
			t.Fatalf("Policy = %q, want %q (the p= value, sp= absent) (Err: %q)", got.Policy, "reject", got.Err)
		}
	})

	// sp= must apply only on the organisational-domain fallback path, never
	// to mail from the organisational domain itself. Both prior subtests
	// send from "mail.example.com", so neither can tell "apply sp only on
	// fallback" apart from "apply sp whenever it's present" — a guard that
	// checked only `rec.SubdomainPolicy != ""` (dropping the `subdomain &&`
	// half) would pass both of them and only fail here.
	t.Run("does not apply to the organisational domain itself", func(t *testing.T) {
		f := &fakeResolver{
			txt: map[string][]string{
				"_dmarc.example.com": {"v=DMARC1; p=reject; sp=none"},
			},
		}
		in := Input{Raw: rawMessage(t, "sender@example.com")}

		got := CheckDMARC(context.Background(), f, DefaultConfig(), in, SPFResult{}, DKIMResult{})

		if got.Policy != "reject" {
			t.Fatalf("Policy = %q, want %q (p=, not the sp=none meant only for subdomains) (Err: %q)", got.Policy, "reject", got.Err)
		}
	})
}

// TestCheckDMARC_DNSFailureYieldsTempErrorNeverFail pins that a DNS
// failure while fetching the DMARC record yields StatusTempError, never
// StatusFail.
func TestCheckDMARC_DNSFailureYieldsTempErrorNeverFail(t *testing.T) {
	f := &fakeResolver{
		tempFail: map[string]bool{"_dmarc.broken.example": true},
	}
	in := Input{Raw: rawMessage(t, "sender@broken.example")}

	got := CheckDMARC(context.Background(), f, DefaultConfig(), in, SPFResult{}, DKIMResult{})

	if got.Status == StatusFail {
		t.Fatalf("Status = %q, a DNS outage must never be reported as Fail", got.Status)
	}
	if got.Status != StatusTempError {
		t.Fatalf("Status = %q, want %q (Err: %q)", got.Status, StatusTempError, got.Err)
	}
}

// TestCheckDMARC_DisabledSkipsDNS pins that Config.EnableDMARC ==
// false yields StatusNone with no DNS query at all.
func TestCheckDMARC_DisabledSkipsDNS(t *testing.T) {
	f := &fakeResolver{
		txt: map[string][]string{
			"_dmarc.example.com": {"v=DMARC1; p=reject"},
		},
	}
	cfg := DefaultConfig()
	cfg.EnableDMARC = false
	in := Input{Raw: rawMessage(t, "sender@example.com")}

	got := CheckDMARC(context.Background(), f, cfg, in, SPFResult{}, DKIMResult{})

	if got.Status != StatusNone {
		t.Fatalf("Status = %q, want %q", got.Status, StatusNone)
	}
	if calls := f.calls.Load(); calls != 0 {
		t.Fatalf("calls = %d, want 0: EnableDMARC=false must not query DNS", calls)
	}
}

// TestCheckDMARC_TempErrorLegDowngradesFailToTempError pins the temperror
// downgrade: if DMARC would otherwise report Fail, and its evaluation
// depended on an SPF or DKIM result that was StatusTempError, DMARC must
// report StatusTempError instead — never Fail. The DKIM check (dkim.go)
// reports an overall StatusTempError when every signature tempfails
// and none pass; without this rule, a domain publishing p=reject whose SPF
// happens not to align would have a legitimate message rejected because of a
// DNS blip during DKIM key lookup, precisely the "a wrong bounce loses the
// message" failure this pipeline exists to avoid. RFC 7489 itself prescribes
// reporting temperror when an underlying mechanism temp-fails.
func TestCheckDMARC_TempErrorLegDowngradesFailToTempError(t *testing.T) {
	f := &fakeResolver{
		txt: map[string][]string{
			"_dmarc.example.com": {"v=DMARC1; p=reject"},
		},
	}
	in := Input{Raw: rawMessage(t, "sender@example.com")}
	spf := SPFResult{Status: StatusFail, Domain: "elsewhere.example"} // not aligned
	dkim := DKIMResult{Status: StatusTempError}                       // could not be checked

	got := CheckDMARC(context.Background(), f, DefaultConfig(), in, spf, dkim)

	if got.Status != StatusTempError {
		t.Fatalf("Status = %q, want %q — DKIM's temperror must not be silently read as a DMARC fail (Err: %q)", got.Status, StatusTempError, got.Err)
	}
	if got.Status == StatusFail {
		t.Fatalf("Status must never be Fail when the DKIM leg it depended on was StatusTempError")
	}
}

// TestCheckDMARC_SPFTempErrorLegDowngradesFailToTempError mirrors
// TestCheckDMARC_TempErrorLegDowngradesFailToTempError for the SPF leg
// instead of the DKIM leg — SPF temp-erroring (its own DNS lookup failed,
// distinct from a DKIM key lookup failing) is at least as common in
// production, and nothing else in this file exercises `spf.Status ==
// StatusTempError` on the downgrade's left-hand side.
func TestCheckDMARC_SPFTempErrorLegDowngradesFailToTempError(t *testing.T) {
	f := &fakeResolver{
		txt: map[string][]string{
			"_dmarc.example.com": {"v=DMARC1; p=reject"},
		},
	}
	in := Input{Raw: rawMessage(t, "sender@example.com")}
	spf := SPFResult{Status: StatusTempError}                             // could not be checked
	dkim := DKIMResult{Status: StatusFail, Signatures: []DKIMSignature{}} // not aligned

	got := CheckDMARC(context.Background(), f, DefaultConfig(), in, spf, dkim)

	if got.Status != StatusTempError {
		t.Fatalf("Status = %q, want %q — SPF's temperror must not be silently read as a DMARC fail (Err: %q)", got.Status, StatusTempError, got.Err)
	}
	if got.Status == StatusFail {
		t.Fatalf("Status must never be Fail when the SPF leg it depended on was StatusTempError")
	}
}

// TestCheckDMARC_GenuineFailIsNotMaskedBySeparateTempError makes sure the
// temperror downgrade doesn't overreach: a real Fail, arrived at
// with both legs fully evaluated (no TempError anywhere in sight), stays
// Fail.
func TestCheckDMARC_GenuineFailIsNotMaskedBySeparateTempError(t *testing.T) {
	f := &fakeResolver{
		txt: map[string][]string{
			"_dmarc.example.com": {"v=DMARC1; p=reject"},
		},
	}
	in := Input{Raw: rawMessage(t, "sender@example.com")}
	spf := SPFResult{Status: StatusFail, Domain: "elsewhere.example"}
	dkim := DKIMResult{
		Status:     StatusFail,
		Signatures: []DKIMSignature{{Domain: "elsewhere.example", Status: StatusFail}},
	}

	got := CheckDMARC(context.Background(), f, DefaultConfig(), in, spf, dkim)

	if got.Status != StatusFail {
		t.Fatalf("Status = %q, want %q — both legs were fully and definitively evaluated", got.Status, StatusFail)
	}
}

// TestOrganisationalDomain pins the Public-Suffix-List-derived organisational
// domain against cases verified directly against
// golang.org/x/net/publicsuffix, including the .co.uk case, pinned
// explicitly rather than left accidental: a last-two-labels approximation
// gets "mail.example.co.uk" and "example.co.uk" right only by coincidence,
// and gets "a.github.io" vs "b.github.io" wrong, because it can't tell a
// multi-label public suffix from a real registrant's domain.
func TestOrganisationalDomain(t *testing.T) {
	cases := []struct {
		domain string
		want   string
	}{
		{"mail.example.co.uk", "example.co.uk"},
		{"example.co.uk", "example.co.uk"},
		{"a.github.io", "a.github.io"},
		{"b.github.io", "b.github.io"},
		{"mail.example.com", "example.com"},
	}
	for _, tc := range cases {
		t.Run(tc.domain, func(t *testing.T) {
			if got := organisationalDomain(tc.domain); got != tc.want {
				t.Fatalf("organisationalDomain(%q) = %q, want %q", tc.domain, got, tc.want)
			}
		})
	}
}

// TestOrganisationalDomain_GithubIODoesNotMergeSiblings is the direct
// consequence of the table above, phrased as the alignment behaviour it's
// meant to protect: two different GitHub Pages sites must not be treated as
// the same DMARC organisation.
func TestOrganisationalDomain_GithubIODoesNotMergeSiblings(t *testing.T) {
	if organisationalDomain("a.github.io") == organisationalDomain("b.github.io") {
		t.Fatalf("a.github.io and b.github.io must not share an organisational domain")
	}
}

// TestCheckDMARC_MissingFromHeaderDoesNotPanic pins the requirement that a
// malformed or absent From header must not panic or error the pipeline: it
// must produce a Status, deterministically.
func TestCheckDMARC_MissingFromHeaderDoesNotPanic(t *testing.T) {
	f := &fakeResolver{}
	in := Input{Raw: rawMessageNoFrom()}

	got := CheckDMARC(context.Background(), f, DefaultConfig(), in, SPFResult{}, DKIMResult{})

	if got.Status != StatusPermError {
		t.Fatalf("Status = %q, want %q (Err: %q)", got.Status, StatusPermError, got.Err)
	}
	if got.FromDomain != "" {
		t.Fatalf("FromDomain = %q, want empty: there is no From header to derive it from", got.FromDomain)
	}
}

// TestCheckDMARC_MalformedFromHeaderDoesNotPanic exercises the same
// requirement for a From header present but not a parsable mailbox.
func TestCheckDMARC_MalformedFromHeaderDoesNotPanic(t *testing.T) {
	f := &fakeResolver{}
	in := Input{Raw: rawMessage(t, "this is not an address")}

	got := CheckDMARC(context.Background(), f, DefaultConfig(), in, SPFResult{}, DKIMResult{})

	if got.Status != StatusPermError {
		t.Fatalf("Status = %q, want %q (Err: %q)", got.Status, StatusPermError, got.Err)
	}
}

// TestCheckDMARC_DisplayNameAndLocalPartNotStored pins the requirement that
// the display name and local part of the From header must not be stored or
// logged — only the domain may be used and kept, in FromDomain.
//
// The DNS lookup is made to fail (tempFail, not an empty txt map) so that
// Err is actually populated: against an empty resolver the lookup takes the
// StatusNone path, where Err is never set at all, and
// strings.Contains("", "secretlocalpart") can never fail regardless of
// what the code does — a leak check that cannot fail is no check. Using
// tempFail exercises a real library-generated error string instead.
func TestCheckDMARC_DisplayNameAndLocalPartNotStored(t *testing.T) {
	f := &fakeResolver{
		tempFail: map[string]bool{"_dmarc.example.com": true},
	}
	in := Input{Raw: rawMessage(t, `"Confidential Display Name" <secretlocalpart@example.com>`)}

	got := CheckDMARC(context.Background(), f, DefaultConfig(), in, SPFResult{}, DKIMResult{})

	if got.Err == "" {
		t.Fatalf("Err is empty — this test needs a populated Err to be a meaningful leak check")
	}
	if got.FromDomain != "example.com" {
		t.Fatalf("FromDomain = %q, want %q", got.FromDomain, "example.com")
	}
	if strings.Contains(got.FromDomain, "secretlocalpart") || strings.Contains(got.FromDomain, "Confidential") {
		t.Fatalf("FromDomain leaked message content: %q", got.FromDomain)
	}
	if strings.Contains(got.Err, "secretlocalpart") || strings.Contains(got.Err, "Confidential") {
		t.Fatalf("Err leaked message content: %q", got.Err)
	}
}

// TestCheckDMARC_MalformedRecordYieldsNone pins RFC 7489 §6.6.3 step 6
// literally: "If the set is now empty, the Mail Receiver ... applies no DMARC
// processing to this message" — the RFC's explicit instruction for a
// record missing a valid "p" tag (here, missing the mandatory p= tag
// entirely). "No DMARC processing" is StatusNone, not a punitive verdict —
// this must not panic and must not silently pass (alignment is never
// evaluated on this path, so it can never produce a false Pass either), but
// it also must not penalise a sender who has a typo in their TXT record as
// if that were an authentication failure.
//
// go-msgauth/dmarc's Parse fails before reaching the RFC's further "unless
// rua is present, in which case send failure reports" refinement, so
// StatusNone is the closest achievable approximation here, not a full
// implementation of step 6.
func TestCheckDMARC_MalformedRecordYieldsNone(t *testing.T) {
	f := &fakeResolver{
		txt: map[string][]string{
			// v=DMARC1 with no p= tag: Parse requires p.
			"_dmarc.example.com": {"v=DMARC1; pct=50"},
		},
	}
	in := Input{Raw: rawMessage(t, "sender@example.com")}

	got := CheckDMARC(context.Background(), f, DefaultConfig(), in, SPFResult{}, DKIMResult{})

	if got.Status != StatusNone {
		t.Fatalf("Status = %q, want %q (Err: %q)", got.Status, StatusNone, got.Err)
	}
}

// TestWrapDNSErr pins wrapDNSErr's classification directly — the shared
// helper behind the fix for a DNS lookup failure that go-msgauth/dmarc and
// go-msgauth/dkim would otherwise both misreport as permanent (see its doc
// comment in dmarc.go): a resolver refusal (REFUSED/NOTIMP/FORMERR-shaped,
// via refusedDNSError) and a canceled or expired context must both be
// promoted to a net.Error reporting Temporary() == true, while a genuine
// negative answer (IsNotFound) and an unrelated error must pass through
// unchanged.
func TestWrapDNSErr(t *testing.T) {
	isTemporary := func(err error) bool {
		var netErr net.Error
		// Temporary is deprecated in the standard library, but it is
		// precisely the assertion go-msgauth/dmarc and go-msgauth/dkim
		// themselves make (unlintable third-party code) to decide whether a
		// resolver failure is transient — wrapDNSErr exists only to satisfy
		// that exact check, so the test has to make it too.
		return errors.As(err, &netErr) && netErr.Temporary() //nolint:staticcheck // asserting the same deprecated interface go-msgauth itself checks
	}

	t.Run("nil passes through", func(t *testing.T) {
		if wrapDNSErr(nil) != nil {
			t.Fatalf("wrapDNSErr(nil) = %v, want nil", wrapDNSErr(nil))
		}
	})

	t.Run("REFUSED-shaped DNSError is promoted to temporary", func(t *testing.T) {
		err := wrapDNSErr(refusedDNSError("example.com."))
		if !isTemporary(err) {
			t.Fatalf("wrapDNSErr(REFUSED) = %v, want a net.Error with Temporary() == true", err)
		}
	})

	t.Run("canceled context is promoted to temporary", func(t *testing.T) {
		err := wrapDNSErr(context.Canceled)
		if !isTemporary(err) {
			t.Fatalf("wrapDNSErr(context.Canceled) = %v, want a net.Error with Temporary() == true", err)
		}
	})

	t.Run("deadline exceeded is promoted to temporary", func(t *testing.T) {
		err := wrapDNSErr(context.DeadlineExceeded)
		if !isTemporary(err) {
			t.Fatalf("wrapDNSErr(context.DeadlineExceeded) = %v, want a net.Error with Temporary() == true", err)
		}
	})

	t.Run("already-temporary DNSError stays temporary", func(t *testing.T) {
		err := wrapDNSErr(tempDNSError("example.com."))
		if !isTemporary(err) {
			t.Fatalf("wrapDNSErr(tempDNSError) = %v, want a net.Error with Temporary() == true", err)
		}
	})

	t.Run("IsNotFound DNSError passes through unchanged", func(t *testing.T) {
		orig := notFoundDNSError("example.com.")
		err := wrapDNSErr(orig)
		var dnsErr *net.DNSError
		if !errors.As(err, &dnsErr) || !dnsErr.IsNotFound {
			t.Fatalf("wrapDNSErr(IsNotFound) = %v, want the original IsNotFound error, unpromoted", err)
		}
		if isTemporary(err) {
			t.Fatalf("wrapDNSErr(IsNotFound) must not be reported as temporary: %v", err)
		}
	})

	t.Run("unrelated error passes through unchanged", func(t *testing.T) {
		orig := errors.New("some other failure")
		if got := wrapDNSErr(orig); got != orig {
			t.Fatalf("wrapDNSErr(unrelated) = %v, want the original error returned unchanged", got)
		}
	})
}

// TestCheckDMARC_DNSRefusalYieldsTempErrorNotPermError is the end-to-end
// counterpart to TestWrapDNSErr: a REFUSED-shaped DNS failure fetching the
// DMARC record — routine in production (rate-limited recursors, resolver
// ACLs, firewalled zones) — must surface through the whole CheckDMARC call
// as StatusTempError, not StatusPermError. Before wrapDNSErr, this fell
// through go-msgauth/dmarc's own unclassified-error branch and was
// indistinguishable, by the time it reached CheckDMARC, from an actually
// malformed published record.
func TestCheckDMARC_DNSRefusalYieldsTempErrorNotPermError(t *testing.T) {
	f := &fakeResolver{
		refused: map[string]bool{"_dmarc.example.com": true},
	}
	in := Input{Raw: rawMessage(t, "sender@example.com")}

	got := CheckDMARC(context.Background(), f, DefaultConfig(), in, SPFResult{}, DKIMResult{})

	if got.Status != StatusTempError {
		t.Fatalf("Status = %q, want %q — a resolver refusal is a DNS problem, not a permanent one (Err: %q)", got.Status, StatusTempError, got.Err)
	}
}

// TestCheckDMARC_MultipleFromHeadersUnevaluable pins an ambiguous From: a
// message with two separate "From:" header lines must be treated as
// unevaluable, the same as a missing header — not silently evaluated
// against whichever one mail.Header.AddressList happens to return (the
// first, since it's built on Header.Get). An attacker able to inject a
// second From header can otherwise aim DMARC's alignment check at a domain
// they control while a mail client renders a different sender from the
// other header.
func TestCheckDMARC_MultipleFromHeadersUnevaluable(t *testing.T) {
	f := &fakeResolver{
		txt: map[string][]string{
			"_dmarc.example.com": {"v=DMARC1; p=reject"},
		},
	}
	in := Input{Raw: rawMessageTwoFromHeaders("attacker@evil.example", "ceo@example.com")}
	spf := SPFResult{Status: StatusPass, Domain: "evil.example"}

	got := CheckDMARC(context.Background(), f, DefaultConfig(), in, spf, DKIMResult{})

	if got.Status != StatusPermError {
		t.Fatalf("Status = %q, want %q — a message with two From headers must be unevaluable (Err: %q)", got.Status, StatusPermError, got.Err)
	}
	if got.Status == StatusPass {
		t.Fatalf("must never authenticate evil.example off the second, victim-looking From header being ignored")
	}
	if got.FromDomain != "" {
		t.Fatalf("FromDomain = %q, want empty: no domain should be extracted from an ambiguous From", got.FromDomain)
	}
}

// A second From does not have to be written the way a strict parser reads
// one to be shown to a person. Space or a fold before the colon, or a bare
// carriage return or line feed in front of the field, hides it from the
// parser this check uses and from few of the programs that display mail.
// Each of these has a From for evil.example that passes SPF, and one for
// example.com that a lenient reader finds too: none is evaluated, as if
// both were plain.
func TestCheckDMARC_ASecondFromOnlyALenientReaderFindsIsStillASecondFrom(t *testing.T) {
	const evil = "From: attacker@evil.example\r\n"
	for name, header := range map[string]string{
		"space before the colon":         "From : ceo@example.com\r\n" + evil,
		"a tab before the colon":         "From\t: ceo@example.com\r\n" + evil,
		"a fold before the colon":        "From\r\n : ceo@example.com\r\n" + evil,
		"behind a bare carriage return":  "Subject: x\rFrom: ceo@example.com\r\n" + evil,
		"behind a bare line feed":        "Subject: x\nFrom: ceo@example.com\r\n" + evil,
		"after the plain one":            evil + "FROM  : ceo@example.com\r\n",
		"both of them written leniently": "From : ceo@example.com\r\nfrom\t: attacker@evil.example\r\n",
	} {
		t.Run(name, func(t *testing.T) {
			f := &fakeResolver{txt: map[string][]string{
				"_dmarc.example.com":  {"v=DMARC1; p=reject"},
				"_dmarc.evil.example": {"v=DMARC1; p=none"},
			}}
			in := Input{Raw: []byte(header + "Subject: hi\r\n\r\nbody\r\n")}
			spf := SPFResult{Status: StatusPass, Domain: "evil.example"}

			got := CheckDMARC(context.Background(), f, DefaultConfig(), in, spf, DKIMResult{})

			if got.Status != StatusPermError {
				t.Fatalf("Status = %q, want %q (FromDomain %q, Err %q)", got.Status, StatusPermError, got.FromDomain, got.Err)
			}
			if got.FromDomain != "" {
				t.Fatalf("FromDomain = %q, want empty", got.FromDomain)
			}
		})
	}
}

// One From, written so that only a lenient reader finds it, is not a sender
// this check can vouch for either: the strict parser finds none.
func TestCheckDMARC_AFromOnlyALenientReaderFindsIsNotEvaluated(t *testing.T) {
	in := Input{Raw: []byte("From : ceo@example.com\r\nSubject: hi\r\n\r\nbody\r\n")}

	got := CheckDMARC(context.Background(), &fakeResolver{}, DefaultConfig(), in, SPFResult{Status: StatusPass, Domain: "example.com"}, DKIMResult{})

	if got.Status != StatusPermError {
		t.Fatalf("Status = %q, want %q", got.Status, StatusPermError)
	}
}

// The name is looked for in the header only, and by the whole name.
func TestCheckDMARC_OnlyAFromFieldOfTheHeaderCounts(t *testing.T) {
	f := &fakeResolver{txt: map[string][]string{"_dmarc.example.com": {"v=DMARC1; p=reject"}}}
	in := Input{Raw: []byte("From: ceo@example.com\r\nX-From: someone@else.example\r\nFrom-Address: x@y.example\r\n" +
		"Subject: From: nobody\r\n\r\nFrom: a line of the body\r\nFrom : another\r\n")}

	got := CheckDMARC(context.Background(), f, DefaultConfig(), in, SPFResult{Status: StatusPass, Domain: "example.com"}, DKIMResult{})

	if got.Status != StatusPass || got.FromDomain != "example.com" {
		t.Fatalf("Status = %q, FromDomain = %q, want pass for example.com (Err %q)", got.Status, got.FromDomain, got.Err)
	}
}

// TestCheckDMARC_MultipleMailboxesInFromUnevaluable pins the same
// unevaluable treatment for a single From header listing more than one
// mailbox — the other shape of the same ambiguity
// TestCheckDMARC_MultipleFromHeadersUnevaluable covers.
func TestCheckDMARC_MultipleMailboxesInFromUnevaluable(t *testing.T) {
	f := &fakeResolver{}
	in := Input{Raw: rawMessage(t, "attacker@evil.example, ceo@example.com")}

	got := CheckDMARC(context.Background(), f, DefaultConfig(), in, SPFResult{}, DKIMResult{})

	if got.Status != StatusPermError {
		t.Fatalf("Status = %q, want %q — a From header naming two mailboxes must be unevaluable (Err: %q)", got.Status, StatusPermError, got.Err)
	}
	if got.FromDomain != "" {
		t.Fatalf("FromDomain = %q, want empty: no domain should be extracted from an ambiguous From", got.FromDomain)
	}
}
