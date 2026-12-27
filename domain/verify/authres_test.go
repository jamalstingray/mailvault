package verify

import (
	"strings"
	"testing"

	"github.com/emersion/go-msgauth/authres"
)

// TestAuthResultsHeader_NamesEachCheckWithRFC8601Value_OneEntryPerSignature
// pins that the header names SPF, DKIM and DMARC with their RFC 8601
// result value, and reports one entry per DKIM signature rather than one
// summary entry for DKIM overall. DNSBL is deliberately not represented:
// RFC 8601 (and its IANA method registry) defines no "dnsbl" method — this
// header states what authentication methods were applied to the sending
// identity, and a blocklist lookup isn't one; inventing a non-standard
// method name here is exactly the kind of thing that breaks interop with
// real MTAs parsing this header. The test pins that omission by counting
// results exactly, not just checking the ones expected are present.
func TestAuthResultsHeader_NamesEachCheckWithRFC8601Value_OneEntryPerSignature(t *testing.T) {
	res := Result{
		SPF: SPFResult{Status: StatusPass},
		DKIM: DKIMResult{
			Status: StatusFail,
			Signatures: []DKIMSignature{
				{Domain: "a.example", Status: StatusPass},
				{Domain: "b.example", Status: StatusFail},
			},
		},
		DMARC: DMARCResult{Status: StatusPass, FromDomain: "example.com"},
		DNSBL: DNSBLResult{Status: StatusFail, Listings: []string{"zen.example"}},
	}
	in := Input{MailFrom: "sender@example.com", HeloDomain: "mail.example.com"}

	header := AuthResultsHeader("mailvault", in, res)
	identity, results := mustParseHeader(t, header)

	if identity != "mailvault" {
		t.Fatalf("identity = %q, want %q", identity, "mailvault")
	}
	if len(results) != 4 {
		t.Fatalf("got %d results, want exactly 4 (spf + 2 dkim signatures + dmarc); results: %+v", len(results), results)
	}

	var sawSPF, sawDMARC bool
	dkimByDomain := map[string]authres.ResultValue{}
	for _, r := range results {
		switch r := r.(type) {
		case *authres.SPFResult:
			sawSPF = true
			if r.Value != authres.ResultPass {
				t.Errorf("spf value = %q, want %q", r.Value, authres.ResultPass)
			}
		case *authres.DKIMResult:
			dkimByDomain[r.Domain] = r.Value
		case *authres.DMARCResult:
			sawDMARC = true
			if r.Value != authres.ResultPass {
				t.Errorf("dmarc value = %q, want %q", r.Value, authres.ResultPass)
			}
			if r.From != "example.com" {
				t.Errorf("dmarc header.from = %q, want %q", r.From, "example.com")
			}
		case *authres.GenericResult:
			t.Errorf("unexpected generic result (method %q) — DNSBL must not appear in this header", r.Method)
		}
	}
	if !sawSPF {
		t.Fatalf("no spf= entry in header")
	}
	if !sawDMARC {
		t.Fatalf("no dmarc= entry in header")
	}
	if dkimByDomain["a.example"] != authres.ResultPass {
		t.Errorf("dkim a.example = %q, want %q", dkimByDomain["a.example"], authres.ResultPass)
	}
	if dkimByDomain["b.example"] != authres.ResultFail {
		t.Errorf("dkim b.example = %q, want %q", dkimByDomain["b.example"], authres.ResultFail)
	}
}

// TestAuthResultsHeader_OmitsNoneAndDisabled pins the first half of the
// omission rule: a disabled or "none" check is omitted from the header
// rather than reported as an explicit "none" entry.
func TestAuthResultsHeader_OmitsNoneAndDisabled(t *testing.T) {
	res := Result{
		SPF:   SPFResult{Status: StatusNone},
		DKIM:  DKIMResult{Status: StatusNone},
		DMARC: DMARCResult{Status: StatusPass, FromDomain: "example.com"},
		DNSBL: DNSBLResult{Status: StatusNone},
	}

	header := AuthResultsHeader("mailvault", Input{}, res)

	if strings.Contains(header, "spf=") {
		t.Errorf("header contains spf= for a StatusNone check: %q", header)
	}
	if strings.Contains(header, "dkim=") {
		t.Errorf("header contains dkim= with no signatures present: %q", header)
	}
	if !strings.Contains(header, "dmarc=pass") {
		t.Errorf("header missing dmarc=pass: %q", header)
	}
}

// TestAuthResultsHeader_DKIMStructuralFailureWithNoSignaturesStillReported
// pins a case the omission rule must not swallow: dkim.go's
// structural-read-failure path (VerifyWithOptions returning a bare error
// before any Verification was produced) reports DKIMResult{Status:
// StatusTempError} with Signatures empty — "practically unreachable" per
// that file's own comment, since in.Raw is always an in-memory byte slice,
// but real, reachable code all the same, not something authresResults may
// treat as equivalent to "no DKIM-Signature header was present". Keying the
// header's DKIM omission purely off len(Signatures) == 0 would silently
// drop this non-None outcome from the header entirely.
func TestAuthResultsHeader_DKIMStructuralFailureWithNoSignaturesStillReported(t *testing.T) {
	res := Result{DKIM: DKIMResult{Status: StatusTempError}}

	header := AuthResultsHeader("mailvault", Input{}, res)

	if !strings.Contains(header, "dkim=temperror") {
		t.Fatalf("header missing dkim=temperror for a non-None DKIM status with no signatures: %q", header)
	}
}

// TestAuthResultsHeader_EmptyResultIsIdentityOnlyNone pins the omission
// rule's second half: when every check is disabled or reports "none", the
// header must never be emitted empty — the correct output is the
// identity-only "identity; none" form, exactly what authres.Format produces
// for a nil results slice.
func TestAuthResultsHeader_EmptyResultIsIdentityOnlyNone(t *testing.T) {
	res := Result{
		SPF:   SPFResult{Status: StatusNone},
		DKIM:  DKIMResult{Status: StatusNone},
		DMARC: DMARCResult{Status: StatusNone},
		DNSBL: DNSBLResult{Status: StatusNone},
	}

	got := AuthResultsHeader("mailvault", Input{}, res)
	want := "Authentication-Results: mailvault; none\r\n"

	if got != want {
		t.Fatalf("AuthResultsHeader = %q, want %q", got, want)
	}
}

// TestAuthResultsHeader_UsesLibraryFormat pins that the header value
// is produced by authres.Format, not by hand-built string concatenation.
// This is asserted by computing the expected value the same way — calling
// authres.Format directly with the equivalent results — and requiring a
// byte-for-byte match, including whatever quoting/spacing authres.Format
// chooses to apply to Helo (which contains a space, forcing its
// value-quoting path); a hand-rolled formatter would have to reimplement
// that quoting exactly to pass this test by accident.
func TestAuthResultsHeader_UsesLibraryFormat(t *testing.T) {
	in := Input{MailFrom: "sender@example.com", HeloDomain: "mail with spaces.example"}
	res := Result{
		SPF:   SPFResult{Status: StatusPass},
		DKIM:  DKIMResult{Status: StatusNone},
		DMARC: DMARCResult{Status: StatusNone},
		DNSBL: DNSBLResult{Status: StatusNone},
	}

	want := "Authentication-Results: " + authres.Format("mailvault", []authres.Result{
		&authres.SPFResult{Value: authres.ResultPass, From: in.MailFrom, Helo: in.HeloDomain},
	}) + "\r\n"

	got := AuthResultsHeader("mailvault", in, res)

	if got != want {
		t.Fatalf("AuthResultsHeader = %q, want %q", got, want)
	}
}

// TestAuthResultsHeader_CRLFInFromDomainCannotInjectHeader guards against
// header injection: the one place attacker-influenced data reaches a header
// this package builds is DMARCResult.FromDomain (ultimately derived from
// the message's RFC5322.From header, see dmarc.go). authres.Format quotes a
// value containing a control character but only escapes an embedded double
// quote — it does not strip CR or LF themselves — so a From domain crafted
// with an embedded line terminator must still not survive into the returned
// header as a second line. Tested directly, for all three shapes an
// injection attempt might use: CRLF, and both bare CR and bare LF, since
// some header parsers treat a bare LF alone as a line terminator.
func TestAuthResultsHeader_CRLFInFromDomainCannotInjectHeader(t *testing.T) {
	cases := []struct {
		name   string
		inject string
	}{
		{"CRLF", "evil.example\r\nX-Injected: true"},
		{"bare LF", "evil.example\nX-Injected: true"},
		{"bare CR", "evil.example\rX-Injected: true"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			res := Result{DMARC: DMARCResult{Status: StatusFail, FromDomain: tc.inject}}

			header := AuthResultsHeader("mailvault", Input{}, res)

			if !strings.HasSuffix(header, "\r\n") {
				t.Fatalf("header does not end with CRLF: %q", header)
			}
			body := strings.TrimSuffix(header, "\r\n")
			if strings.ContainsAny(body, "\r\n") {
				t.Fatalf("header carries an embedded CR or LF ahead of its terminator — multi-line injection possible: %q", header)
			}
		})
	}
}

// TestSanitizeAuthResults_RenamesOwnIdentityLeavesOthersAlone pins the
// trust-boundary rule: RFC 8601 §5 requires a receiver at its own
// trust boundary to remove any Authentication-Results header already
// claiming to be that receiver's own verdict, before adding its genuine
// one — otherwise a spammer can embed a forged header naming this
// deployment's identity and the client has no way to tell it apart from the
// real one once both are sealed inside the same ciphertext. A header naming
// a *different* authserv-id is a different receiver's legitimate,
// informational header and must survive completely untouched.
func TestSanitizeAuthResults_RenamesOwnIdentityLeavesOthersAlone(t *testing.T) {
	raw := "Received: from attacker.example\r\n" +
		"Authentication-Results: mailvault.example; spf=pass smtp.mailfrom=paypal.com; dkim=pass header.d=paypal.com; dmarc=pass header.from=paypal.com\r\n" +
		"Authentication-Results: other-receiver.example; spf=fail\r\n" +
		"From: attacker@evil.example\r\n" +
		"To: victim@example.com\r\n" +
		"Subject: hi\r\n" +
		"\r\n" +
		"body text, not touched\r\n"

	got := string(SanitizeAuthResults([]byte(raw), "mailvault.example"))

	if strings.Contains(got, "\r\nAuthentication-Results: mailvault.example") {
		t.Fatalf("forged header still names our identity as Authentication-Results: %q", got)
	}
	if !strings.Contains(got, "\r\nX-Original-Authentication-Results: mailvault.example; spf=pass smtp.mailfrom=paypal.com") {
		t.Fatalf("forged header was not renamed with its content preserved verbatim: %q", got)
	}
	if !strings.Contains(got, "\r\nAuthentication-Results: other-receiver.example; spf=fail\r\n") {
		t.Fatalf("a different receiver's legitimate header must survive completely untouched: %q", got)
	}
	if !strings.HasSuffix(got, "\r\n\r\nbody text, not touched\r\n") {
		t.Fatalf("the body must never be inspected or modified: %q", got)
	}
}

// TestSanitizeAuthResults_FoldedForgedHeaderStillMatched pins the folded-
// continuation-line handling SanitizeAuthResults' doc comment calls out: a
// forged header wrapped across several physical lines (RFC 5322 §2.2.3) must
// still be recognised and renamed as one unit, not just its first line.
func TestSanitizeAuthResults_FoldedForgedHeaderStillMatched(t *testing.T) {
	raw := "Authentication-Results: mailvault.example;\r\n" +
		" spf=pass smtp.mailfrom=paypal.com\r\n" +
		"From: attacker@evil.example\r\n" +
		"\r\n" +
		"body\r\n"

	got := string(SanitizeAuthResults([]byte(raw), "mailvault.example"))

	if strings.HasPrefix(got, "Authentication-Results: mailvault.example") {
		t.Fatalf("folded forged header not renamed: %q", got)
	}
	if !strings.HasPrefix(got, "X-Original-Authentication-Results: mailvault.example;\r\n spf=pass smtp.mailfrom=paypal.com\r\n") {
		t.Fatalf("folded forged header content not preserved verbatim across its continuation line: %q", got)
	}
}

// TestSanitizeAuthResults_QuotedOwnIdentityIsStillMatched pins the
// quoted-string form of the authserv-id. RFC 8601 §2.2 defines authserv-id
// as a "value", which RFC 2045 §5.1 defines as token / quoted-string, so
// `"mailvault.example"` is a syntactically legal way to write our identity
// and any conforming client dequotes it back to ours. authres.Parse accepts
// it and hands back the id with its delimiters still attached, so a naive
// comparison against the bare identity misses — leaving the forgery sitting
// beside the header we prepend, which is exactly the ambiguity this function
// exists to remove. Every subtest covers a different route to the
// comparison: the parser's success path, its error path via leadingToken,
// and a quoted-pair that only resolves to our identity after unescaping.
func TestSanitizeAuthResults_QuotedOwnIdentityIsStillMatched(t *testing.T) {
	cases := []struct {
		name  string
		field string
	}{
		{
			// authres.Parse succeeds and returns `"mailvault.example"`.
			name:  "parses cleanly",
			field: `Authentication-Results: "mailvault.example"; spf=pass smtp.mailfrom=paypal.com`,
		},
		{
			// Deliberately malformed after the id so authres.Parse fails and
			// leadingToken runs — it must delimit on the closing quote, not
			// on the space inside it.
			name:  "falls back to leadingToken",
			field: `Authentication-Results: "mailvault.example"; =;= not a real result`,
		},
		{
			// A quoted-pair (RFC 5322 §3.2.1) escaping an ordinary octet:
			// only unescaping reveals our identity.
			name:  "quoted-pair unescapes to our identity",
			field: `Authentication-Results: "mailvault\.example"; spf=pass smtp.mailfrom=paypal.com`,
		},
		{
			// An unterminated quoted-string is unquoted anyway: erring
			// toward matching costs a forgery its name, erring the other way
			// leaves it in place.
			name:  "unterminated quoted-string",
			field: `Authentication-Results: "mailvault.example; spf=pass`,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			raw := tc.field + "\r\n" +
				"Authentication-Results: \"other-receiver.example\"; spf=fail\r\n" +
				"From: attacker@evil.example\r\n" +
				"\r\n" +
				"body\r\n"

			got := string(SanitizeAuthResults([]byte(raw), "mailvault.example"))

			if strings.HasPrefix(got, "Authentication-Results:") {
				t.Fatalf("forged header with a quoted authserv-id was not renamed: %q", got)
			}
			if !strings.HasPrefix(got, "X-Original-Authentication-Results: "+tc.field[len("Authentication-Results: "):]) {
				t.Fatalf("renamed header did not preserve its value verbatim: %q", got)
			}
			if !strings.Contains(got, "\r\nAuthentication-Results: \"other-receiver.example\"; spf=fail\r\n") {
				t.Fatalf("another receiver's QUOTED authserv-id must survive untouched: %q", got)
			}
			if !strings.HasSuffix(got, "\r\n\r\nbody\r\n") {
				t.Fatalf("the body must never be modified: %q", got)
			}
		})
	}
}

// TestSanitizeAuthResults_NoPriorHeaderIsANoOp proves the common case — a
// message that never carried an Authentication-Results header at all —
// passes through byte for byte.
func TestSanitizeAuthResults_NoPriorHeaderIsANoOp(t *testing.T) {
	raw := "From: a@example.com\r\nTo: b@example.com\r\n\r\nhello\r\n"

	got := string(SanitizeAuthResults([]byte(raw), "mailvault.example"))

	if got != raw {
		t.Fatalf("SanitizeAuthResults = %q, want unchanged %q", got, raw)
	}
}

// mustParseHeader strips the "Authentication-Results: " name and trailing
// CRLF that AuthResultsHeader adds around authres.Format's return value, and
// parses what's left with the same library's own Parse — round-tripping
// through the real parser is further evidence the value came from Format
// and not a hand-rolled approximation of its output.
func mustParseHeader(t *testing.T, header string) (identity string, results []authres.Result) {
	t.Helper()
	const prefix = "Authentication-Results: "
	if !strings.HasPrefix(header, prefix) {
		t.Fatalf("header = %q, missing prefix %q", header, prefix)
	}
	if !strings.HasSuffix(header, "\r\n") {
		t.Fatalf("header = %q, missing trailing CRLF", header)
	}
	value := strings.TrimSuffix(strings.TrimPrefix(header, prefix), "\r\n")

	identity, results, err := authres.Parse(value)
	if err != nil {
		t.Fatalf("authres.Parse(%q) failed: %v", value, err)
	}
	return identity, results
}

// A message this server has nothing to rename in is most of its mail, and a
// message can be 25 MiB: it comes back as the bytes it was, not as a copy.
func TestSanitizeAuthResults_AMessageWithNothingToRenameIsNotCopied(t *testing.T) {
	for name, raw := range map[string][]byte{
		"no such field":                  []byte("From: a@b.test\r\nSubject: hi\r\n\r\nbody\r\n"),
		"another server's verdict":       []byte("Authentication-Results: other.example; spf=pass\r\nFrom: a@b.test\r\n\r\nbody\r\n"),
		"a header and no body":           []byte("From: a@b.test\r\n"),
		"this server's name in the body": []byte("From: a@b.test\r\n\r\nAuthentication-Results: mailvault; spf=pass\r\n"),
	} {
		t.Run(name, func(t *testing.T) {
			got := SanitizeAuthResults(raw, "mailvault")
			if string(got) != string(raw) {
				t.Fatalf("SanitizeAuthResults = %q, want it unchanged", got)
			}
			if &got[0] != &raw[0] {
				t.Fatal("the message came back as a copy of itself")
			}
		})
	}
}

func TestHeaderSize(t *testing.T) {
	cases := []struct {
		name   string
		raw    string
		size   int
		fields int
	}{
		{"empty", "", 0, 0},
		{"a header and a body", "A: b\r\nC: d\r\n\r\nE: f\r\n", 12, 2},
		{"the body's lines are not fields", "A: b\r\n\r\nC: d\r\nE: f\r\n", 6, 1},
		{"a folded field is one field", "A: b\r\n c\r\n\td\r\nE: f\r\n\r\n", 20, 2},
		{"no blank line: all of it is header", "A: b\r\nC: d\r\n", 12, 2},
		{"no line ending at the end", "A: b\r\nC: d", 10, 2},
		{"opens with the blank line", "\r\nA: b\r\n", 0, 0},
		{"bare line feeds", "A: b\nC: d\n\nbody\n", 10, 2},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			size, fields := HeaderSize([]byte(tc.raw))
			if size != tc.size || fields != tc.fields {
				t.Errorf("HeaderSize(%q) = %d bytes, %d fields; want %d, %d", tc.raw, size, fields, tc.size, tc.fields)
			}
			// The header's end, as the rest of the package finds it.
			if end := findHeaderEnd([]byte(tc.raw)); size != end {
				t.Errorf("HeaderSize(%q) ends the header at %d, findHeaderEnd at %d", tc.raw, size, end)
			}
		})
	}
}
