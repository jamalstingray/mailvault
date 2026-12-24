package verify

import (
	"bytes"
	"context"
	"log/slog"
	"net"
	"strings"
	"testing"
	"time"
)

// testLogger returns a *slog.Logger that discards everything, for tests that
// don't care about log output, plus the buffer a test that does care (see
// TestVerify_LogsNothingMessageDerived) can inspect instead.
func testLogger() (*slog.Logger, *bytes.Buffer) {
	var buf bytes.Buffer
	return slog.New(slog.NewTextHandler(&buf, nil)), &buf
}

// blockingResolver blocks every Lookup* call until ctx is done, then returns
// the same shape a real *net.Resolver produces when a lookup's context
// deadline expires mid-query: a *net.DNSError with IsTimeout set (so its
// Temporary() reports true) that also unwraps to the original context
// error — see GOROOT's src/net/net.go newDNSError, which every real
// *net.Resolver call is routed through on a context timeout (mapErr maps
// context.DeadlineExceeded to an internal error whose Timeout() is true,
// and newDNSError copies that into DNSError.IsTimeout, plus sets UnwrapErr
// to the original context error).
//
// Returning ctx.Err() bare here, instead of wrapped this way, would make
// this fake diverge from what production actually calls this package's
// checks with — and silently prove nothing: neither
// blitiri.com.ar/go/spf's isTemporary (spf.go's own source, an
// `err.(*net.DNSError)` type assertion — a bare context error fails that
// assertion and falls through to spf's *permanent*-error branch) nor this
// package's wrapDNSErr's *net.DNSError branch would recognise a bare
// context error as temporary the way they recognise this shape. A fake
// that returned ctx.Err() unwrapped would still exercise Verify's own
// timeout plumbing, but would misrepresent how SPF in particular classifies
// a real DNS timeout, exactly the gap TestVerify_SPFTimeoutProducesTempFail
// exists to close.
//
// Unlike fakeResolver — which answers synchronously and never even inspects
// ctx — this models a resolver that is genuinely still in flight when a
// deadline fires, so tests using it can assert Verify returns within a
// bounded wall-clock window without a real network or a flaky race against
// however long a real DNS timeout takes.
type blockingResolver struct{}

// blockingTimeoutError builds the *net.DNSError a real *net.Resolver
// returns when ctx's deadline expires mid-lookup (see blockingResolver's
// doc comment for why this shape, not a bare context error, is what every
// Lookup* method below must return).
func blockingTimeoutError(name string) error {
	return &net.DNSError{
		Err:       context.DeadlineExceeded.Error(),
		Name:      name,
		IsTimeout: true,
		UnwrapErr: context.DeadlineExceeded,
	}
}

func (blockingResolver) LookupTXT(ctx context.Context, name string) ([]string, error) {
	<-ctx.Done()
	return nil, blockingTimeoutError(name)
}

func (blockingResolver) LookupMX(ctx context.Context, name string) ([]*net.MX, error) {
	<-ctx.Done()
	return nil, blockingTimeoutError(name)
}

func (blockingResolver) LookupIPAddr(ctx context.Context, name string) ([]net.IPAddr, error) {
	<-ctx.Done()
	return nil, blockingTimeoutError(name)
}

func (blockingResolver) LookupAddr(ctx context.Context, name string) ([]string, error) {
	<-ctx.Done()
	return nil, blockingTimeoutError(name)
}

var _ Resolver = blockingResolver{}

// TestVerify_DMARCRunsAfterSPFAndDKIM pins property 1: DMARC consumes SPF's
// and DKIM's results, so it must run after them, never before or
// concurrently with them.
//
// This is tested behaviourally, not by instrumenting call order: the
// message's SPF passes and aligns with the From domain, and no DKIM
// signature is present. If Verify fed DMARC a zero-value SPFResult (i.e. it
// ran DMARC before SPF finished, or otherwise never threaded SPF's real
// outcome through), neither identifier would align, the record's p=reject
// would produce DMARCResult.Status == StatusFail, and Decide's ladder would
// quarantine the message (rule 5) instead of accepting it (rule 3). Only
// the correct order produces ActionAccept.
func TestVerify_DMARCRunsAfterSPFAndDKIM(t *testing.T) {
	f := &fakeResolver{
		txt: map[string][]string{
			"aligned.example":        {"v=spf1 ip4:192.0.2.10 -all"},
			"_dmarc.aligned.example": {"v=DMARC1; p=reject"},
		},
	}
	cfg := DefaultConfig()
	log, _ := testLogger()
	v := New(cfg, f, log)

	in := Input{
		RemoteIP:   net.ParseIP("192.0.2.10"),
		HeloDomain: "mail.aligned.example",
		MailFrom:   "sender@aligned.example",
		Raw:        rawMessage(t, "sender@aligned.example"),
	}

	got := v.Verify(context.Background(), in)

	if got.SPF.Status != StatusPass {
		t.Fatalf("SPF.Status = %q, want %q (Err: %q)", got.SPF.Status, StatusPass, got.SPF.Err)
	}
	if got.DMARC.Status != StatusPass {
		t.Fatalf("DMARC.Status = %q, want %q (Err: %q) — DMARC did not see SPF's real result", got.DMARC.Status, StatusPass, got.DMARC.Err)
	}
	if !got.DMARC.SPFAligned {
		t.Fatalf("DMARC.SPFAligned = false, want true")
	}
	if got.Action != ActionAccept {
		t.Fatalf("Action = %q, want %q — a message that authenticated cleanly must not be quarantined or rejected", got.Action, ActionAccept)
	}
}

// TestVerify_DNSBLTimeoutDoesNotDeferDelivery pins Finding I4 of the Phase
// 2b review at the full pipeline level (see
// TestDecide_DNSBLTempErrorDoesNotDeferDelivery in action_test.go for the
// same property pinned directly against Decide): a genuinely unreachable
// DNSBL — modelled here with blockingResolver, which blocks every lookup
// until ctx's deadline actually fires, the same shape a real network outage
// produces — must still yield DNSBL.Status == StatusTempError (the check
// itself must honestly report it couldn't complete) but must NOT defer
// delivery of the message. DNSBL is a reputation contributor, not a policy
// input, and its unavailability should leave that contribution absent from
// the score rather than 451 every message that happens to touch it.
//
// This test used to be TestVerify_TimeoutProducesTempFail, asserting the
// opposite (ActionTempFail) as an instance of the general "an unfinished
// verification must never read as a clean bill of health" property. That
// general property still holds — SPF is still exempt from nothing, see
// TestVerify_SPFTimeoutProducesTempFail below, which is unaffected by this
// change — but DNSBL specifically was carved out of it by design (Finding
// I4), so pinning the general property through DNSBL specifically was
// pinning the wrong behaviour once that fix landed. Renamed and updated
// rather than deleted, since a real end-to-end (not just Decide-level)
// regression test for this exemption is exactly what would catch someone
// re-adding the DNSBL disjunct to Decide's rule 9.
func TestVerify_DNSBLTimeoutDoesNotDeferDelivery(t *testing.T) {
	cfg := DefaultConfig()
	cfg.EnableSPF = false
	cfg.EnableDKIM = false
	cfg.EnableDMARC = false
	cfg.EnableDNSBL = true
	cfg.DNSBLZones = []string{"zen.test.invalid"}
	cfg.Timeout = 30 * time.Millisecond

	log, _ := testLogger()
	v := New(cfg, blockingResolver{}, log)

	in := Input{RemoteIP: net.ParseIP("198.51.100.7")}

	start := time.Now()
	got := v.Verify(context.Background(), in)
	elapsed := time.Since(start)

	if got.DNSBL.Status != StatusTempError {
		t.Fatalf("DNSBL.Status = %q, want %q — the check itself must still honestly report it could not complete", got.DNSBL.Status, StatusTempError)
	}
	if got.Action == ActionTempFail {
		t.Fatalf("Action = %q — a DNSBL outage must not defer delivery (Finding I4)", got.Action)
	}
	if got.Action != ActionAccept {
		t.Fatalf("Action = %q, want %q (SPF none + DKIM none score 0.3, under QuarantineAt; DNSBL's temp-failed contribution is absent, not scored)", got.Action, ActionAccept)
	}
	// Generous upper bound: this only needs to prove Verify didn't hang
	// waiting on a resolver that will never answer — not pin an exact
	// duration, which would make the test flaky under CI scheduling jitter.
	if elapsed > 2*time.Second {
		t.Fatalf("Verify took %s, want it bounded by cfg.Timeout (%s)", elapsed, cfg.Timeout)
	}
}

// TestVerify_SPFTimeoutProducesTempFail extends property 2 to SPF
// specifically — the one check whose DNS-failure classification does not go
// through this package's own wrapDNSErr at all. spf.go passes the Resolver
// straight to blitiri.com.ar/go/spf via spf.WithResolver, so whether a
// context timeout reads as StatusTempError (safe) or something else (not
// safe) rests entirely on that third-party library's own isTemporary — an
// `err.(*net.DNSError)` type assertion (spf.go's verified library facts) —
// rather than on anything this package unit-tests directly the way
// dmarc_test.go's TestWrapDNSErr does for the other three checks. Decide's
// ladder also treats SPF differently from DKIM: rule 8 checks
// r.SPF.Status == StatusTempError directly, not via DMARC's propagation the
// way DKIM's temp-error reaches rule 7, so a misclassification here would
// bypass DMARC's rule entirely rather than being caught downstream of it.
//
// This deliberately does not assert anything about the library's internal
// error classification directly — that would couple this test to
// undocumented behaviour of code this package doesn't own. Instead it
// exercises the real, deployed path: production spf.go, calling the real
// library, against blockingResolver (which reproduces the exact
// *net.DNSError shape a real *net.Resolver returns on a context timeout —
// see blockingResolver's own doc comment for why that fidelity matters
// here specifically).
func TestVerify_SPFTimeoutProducesTempFail(t *testing.T) {
	cfg := DefaultConfig()
	cfg.EnableSPF = true
	cfg.EnableDKIM = false
	cfg.EnableDMARC = false
	cfg.EnableDNSBL = false
	cfg.Timeout = 30 * time.Millisecond

	log, _ := testLogger()
	v := New(cfg, blockingResolver{}, log)

	in := Input{
		RemoteIP:   net.ParseIP("198.51.100.7"),
		HeloDomain: "mail.example.com",
		MailFrom:   "sender@example.com",
	}

	start := time.Now()
	got := v.Verify(context.Background(), in)
	elapsed := time.Since(start)

	if got.SPF.Status != StatusTempError {
		t.Fatalf("SPF.Status = %q, want %q (Err: %q)", got.SPF.Status, StatusTempError, got.SPF.Err)
	}
	if got.Action != ActionTempFail {
		t.Fatalf("Action = %q, want %q — an unfinished SPF check must never read as accepted", got.Action, ActionTempFail)
	}
	if elapsed > 2*time.Second {
		t.Fatalf("Verify took %s, want it bounded by cfg.Timeout (%s)", elapsed, cfg.Timeout)
	}
}

// TestVerify_CallerContextCancelsInFlightWork pins the "Ordering" section's
// requirement that the caller's ctx, not just cfg.Timeout, bounds the
// pipeline: cfg.Timeout is set far longer than the caller's own deadline, so
// if Verify only respected its own internal timeout, this would block for
// the full 5 seconds instead of returning shortly after the caller's ctx
// expires.
//
// SPF is the vehicle here (not DNSBL, as an earlier version of this test
// used): after Finding I4 (Phase 2b review), a temp-failed DNSBL no longer
// produces ActionTempFail at all (see
// TestVerify_DNSBLTimeoutDoesNotDeferDelivery, above), which would make
// this test's assertion fail for a reason that has nothing to do with the
// property it exists to prove — ctx bounding the pipeline. SPF's temperror
// still always defers (rule 9), so it stays a valid vehicle for that
// property regardless of DNSBL's own exemption.
func TestVerify_CallerContextCancelsInFlightWork(t *testing.T) {
	cfg := DefaultConfig()
	cfg.EnableSPF = true
	cfg.EnableDKIM = false
	cfg.EnableDMARC = false
	cfg.EnableDNSBL = false
	cfg.Timeout = 5 * time.Second

	log, _ := testLogger()
	v := New(cfg, blockingResolver{}, log)

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer cancel()

	in := Input{
		RemoteIP:   net.ParseIP("198.51.100.7"),
		HeloDomain: "mail.example.com",
		MailFrom:   "sender@example.com",
	}

	start := time.Now()
	got := v.Verify(ctx, in)
	elapsed := time.Since(start)

	if got.Action != ActionTempFail {
		t.Fatalf("Action = %q, want %q", got.Action, ActionTempFail)
	}
	if elapsed > 2*time.Second {
		t.Fatalf("Verify took %s, want it bounded by the caller's ctx (30ms), not cfg.Timeout (%s)", elapsed, cfg.Timeout)
	}
}

// TestVerify_DisabledChecksCostNoDNSQuery pins property 3: with every check
// disabled, Verify reports StatusNone across the board and issues zero DNS
// lookups — for an input that, with the checks enabled, would generate
// several (a MailFrom domain to query for SPF, a From header for DMARC, an
// IP with DNSBL zones configured).
func TestVerify_DisabledChecksCostNoDNSQuery(t *testing.T) {
	f := &fakeResolver{
		txt: map[string][]string{
			"example.com":        {"v=spf1 -all"},
			"_dmarc.example.com": {"v=DMARC1; p=reject"},
		},
	}
	cfg := DefaultConfig()
	cfg.EnableSPF = false
	cfg.EnableDKIM = false
	cfg.EnableDMARC = false
	cfg.EnableDNSBL = false
	log, _ := testLogger()
	v := New(cfg, f, log)

	in := Input{
		RemoteIP:   net.ParseIP("192.0.2.1"),
		HeloDomain: "mail.example.com",
		MailFrom:   "sender@example.com",
		Raw:        rawMessage(t, "sender@example.com"),
	}

	got := v.Verify(context.Background(), in)

	for name, status := range map[string]Status{
		"SPF":   got.SPF.Status,
		"DKIM":  got.DKIM.Status,
		"DMARC": got.DMARC.Status,
		"DNSBL": got.DNSBL.Status,
	} {
		if status != StatusNone {
			t.Errorf("%s.Status = %q, want %q", name, status, StatusNone)
		}
	}
	if calls := f.calls.Load(); calls != 0 {
		t.Fatalf("resolver was called %d times, want 0", calls)
	}
	if got.Action != ActionAccept {
		t.Fatalf("Action = %q, want %q — nothing ran, nothing to flag", got.Action, ActionAccept)
	}
}

// TestVerify_NeverPanicsOrErrorsOnAdversarialInput pins property 4: Verify
// has no error return at all (enforced by its signature — this test can't
// make that any more true), and every failure mode inside the four checks
// must resolve to a Status rather than propagate as a panic. This drives
// every check down a failure path at once: a malformed message (no headers,
// so DMARC's From-header parse fails permanently), a resolver that
// temp-fails every query SPF/DKIM/DNSBL would make, and DNSBL zones
// configured so it has something to ask.
func TestVerify_NeverPanicsOrErrorsOnAdversarialInput(t *testing.T) {
	f := &fakeResolver{
		tempFail: map[string]bool{
			"broken.example":                  true,
			"4.3.2.1.zen.test.invalid":        true,
			"broken.example.zen.test.invalid": true,
		},
	}
	cfg := DefaultConfig()
	cfg.DNSBLZones = []string{"zen.test.invalid"}
	cfg.DNSBLDomainZones = []string{"zen.test.invalid"}
	log, _ := testLogger()
	v := New(cfg, f, log)

	in := Input{
		RemoteIP:   net.ParseIP("1.2.3.4"),
		HeloDomain: "broken.example",
		MailFrom:   "sender@broken.example",
		Raw:        []byte("not a valid RFC822 message at all, no headers, no blank line"),
	}

	got := v.Verify(context.Background(), in)

	switch got.Action {
	case ActionAccept, ActionQuarantine, ActionReject, ActionTempFail:
		// any of these is a valid, deliberate outcome; the property under
		// test is only that Verify returned one at all, without panicking.
	default:
		t.Fatalf("Action = %q, not one of the defined Action values", got.Action)
	}
	if got.Score < 0 || got.Score > 1 {
		t.Fatalf("Score = %v, want a value in [0, 1]", got.Score)
	}
}

// TestVerify_LogsNothingMessageDerived pins property 5: the only things
// Verify logs are the action, the four statuses, and the score. It must
// never log the From header, the subject, or the body — this test plants a
// distinctive secret in all three and asserts none of them appear in the
// captured log output, while the expected structured fields do.
func TestVerify_LogsNothingMessageDerived(t *testing.T) {
	const (
		distinctiveLocalPart = "z9k2-do-not-log-this-local-part"
		distinctiveDomain    = "leaky-secret-domain.example"
		distinctiveSubject   = "TOP SECRET SUBJECT LINE 8f3c1a"
		distinctiveBody      = "TOP SECRET BODY CONTENT 71bd9e"
	)
	raw := []byte("From: " + distinctiveLocalPart + "@" + distinctiveDomain + "\r\n" +
		"To: recipient@example.net\r\n" +
		"Subject: " + distinctiveSubject + "\r\n" +
		"\r\n" +
		distinctiveBody + "\r\n")

	f := &fakeResolver{}
	cfg := DefaultConfig()
	log, buf := testLogger()
	v := New(cfg, f, log)

	in := Input{
		RemoteIP:   net.ParseIP("192.0.2.1"),
		HeloDomain: distinctiveDomain,
		MailFrom:   distinctiveLocalPart + "@" + distinctiveDomain,
		Raw:        raw,
	}

	got := v.Verify(context.Background(), in)

	out := buf.String()
	for _, marker := range []string{distinctiveLocalPart, distinctiveDomain, distinctiveSubject, distinctiveBody} {
		if strings.Contains(out, marker) {
			t.Fatalf("log output contains message-derived content %q\nfull output: %s", marker, out)
		}
	}

	for _, want := range []string{
		string(got.Action),
		"score",
		string(got.SPF.Status),
		string(got.DKIM.Status),
		string(got.DMARC.Status),
		string(got.DNSBL.Status),
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("log output missing expected field %q\nfull output: %s", want, out)
		}
	}
}
