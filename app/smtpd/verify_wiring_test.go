package smtpd

import (
	"io"
	"log/slog"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/emersion/go-smtp"
	"github.com/mailvault/mailvault/domain/forward"
	"github.com/mailvault/mailvault/domain/verify"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// --- Wiring the anti-spam pipeline into inbound SMTP ---
//
// Each test names the property it pins in its own doc comment.

// TestVerifyActionAcceptIsDeliveredAndTaggedAccept pins the accept path: an
// accepted message is delivered, and its envelope is tagged ActionAccept.
func TestVerifyActionAcceptIsDeliveredAndTaggedAccept(t *testing.T) {
	fv := &fakeVerifier{result: verify.Result{Action: verify.ActionAccept}}
	fd := &fakeDeliverer{known: map[string]forward.Route{
		"hello@example.com": {AddressID: "a1", Destinations: []string{"x@dest.test"}},
	}}
	cfg := testConfig()
	cfg.Verifier = fv
	addr := startServer(t, cfg, fd)

	require.NoError(t, sendOne(t, addr, "hello@example.com"))

	delivered, to, _ := fd.snapshot()
	require.Len(t, delivered, 1, "an accepted message must be delivered")
	assert.Equal(t, [][]string{{"a1"}}, to)

	fd.mu.Lock()
	defer fd.mu.Unlock()
	require.Len(t, fd.deliveredEnv, 1)
	assert.Equal(t, verify.ActionAccept, fd.deliveredEnv[0].Action)
}

// TestVerifyActionQuarantineIsStillForwarded pins the property most likely
// to be got wrong: quarantine is not a synonym for "drop". A quarantined
// message must still reach the deliverer, still be forwarded, and be tagged
// ActionQuarantine (which forward.Deliver turns into an X-MailVault-Action
// header) rather than rejected or silently dropped: an agent waiting on a
// signup confirmation must never have it silently vanish because a spam
// filter tagged it.
func TestVerifyActionQuarantineIsStillForwarded(t *testing.T) {
	fv := &fakeVerifier{result: verify.Result{Action: verify.ActionQuarantine, Score: 0.7}}
	fd := &fakeDeliverer{known: map[string]forward.Route{
		"hello@example.com": {AddressID: "a1", Destinations: []string{"x@dest.test"}},
	}}
	cfg := testConfig()
	cfg.Verifier = fv
	addr := startServer(t, cfg, fd)

	require.NoError(t, sendOne(t, addr, "hello@example.com"),
		"a quarantined message must still be accepted at the SMTP level, not rejected")

	delivered, to, _ := fd.snapshot()
	require.Len(t, delivered, 1, "a quarantined message must still be forwarded — never dropped")
	assert.Equal(t, [][]string{{"a1"}}, to)

	fd.mu.Lock()
	defer fd.mu.Unlock()
	require.Len(t, fd.deliveredEnv, 1)
	assert.Equal(t, verify.ActionQuarantine, fd.deliveredEnv[0].Action)
}

// TestVerifyActionRejectReturns550AndRelaysNothing pins that a
// rejected message is refused at DATA and never reaches the deliverer, so
// nothing is ever relayed onward.
func TestVerifyActionRejectReturns550AndRelaysNothing(t *testing.T) {
	fv := &fakeVerifier{result: verify.Result{Action: verify.ActionReject, Score: 0.95}}
	fd := &fakeDeliverer{known: map[string]forward.Route{
		"hello@example.com": {AddressID: "a1", Destinations: []string{"x@dest.test"}},
	}}
	cfg := testConfig()
	cfg.Verifier = fv
	addr := startServer(t, cfg, fd)

	err := sendOne(t, addr, "hello@example.com")

	require.Error(t, err)
	assertSMTPCode(t, err, 550)

	delivered, _, _ := fd.snapshot()
	assert.Empty(t, delivered, "a rejected message must never reach the deliverer")
}

// TestVerifyActionTempFailReturns451AndRelaysNothing pins that a
// message the pipeline could not resolve is asked to be retried, and
// nothing is relayed onward in the meantime.
func TestVerifyActionTempFailReturns451AndRelaysNothing(t *testing.T) {
	fv := &fakeVerifier{result: verify.Result{Action: verify.ActionTempFail}}
	fd := &fakeDeliverer{known: map[string]forward.Route{
		"hello@example.com": {AddressID: "a1", Destinations: []string{"x@dest.test"}},
	}}
	cfg := testConfig()
	cfg.Verifier = fv
	addr := startServer(t, cfg, fd)

	err := sendOne(t, addr, "hello@example.com")

	require.Error(t, err)
	assertSMTPCode(t, err, 451)

	delivered, _, _ := fd.snapshot()
	assert.Empty(t, delivered, "a tempfailed message must never reach the deliverer")
}

// TestVerifyHeaderIsHandedToTheDelivererNotPrepended pins where the header
// is added: the session does not prepend Authentication-Results itself, it
// hands the header text to the deliverer in
// forward.Envelope.AuthResultsHeader and forward.Deliver puts it underneath
// its own Received: line (RFC 5321 §4.4 wants the newest trace field on
// top). Prepending it here would leave the relayed message with
// Authentication-Results ABOVE the Received: field that describes the hop
// which produced it.
func TestVerifyHeaderIsHandedToTheDelivererNotPrepended(t *testing.T) {
	fv := &fakeVerifier{result: verify.Result{
		Action: verify.ActionAccept,
		SPF:    verify.SPFResult{Status: verify.StatusPass, Domain: "example.net"},
	}}
	fd := &fakeDeliverer{known: map[string]forward.Route{
		"hello@example.com": {AddressID: "a1", Destinations: []string{"x@dest.test"}},
	}}
	cfg := testConfig()
	cfg.Verifier = fv
	addr := startServer(t, cfg, fd)

	require.NoError(t, sendOne(t, addr, "hello@example.com"))

	delivered, _, _ := fd.snapshot()
	require.Len(t, delivered, 1)
	assert.Equal(t, "Subject: hi\r\n\r\nbody\r\n", string(delivered[0]),
		"the raw message handed to Deliver must be unmodified; the trace headers are forward.Deliver's job")

	fd.mu.Lock()
	defer fd.mu.Unlock()
	require.Len(t, fd.deliveredEnv, 1)
	header := fd.deliveredEnv[0].AuthResultsHeader
	assert.True(t, strings.HasPrefix(header, "Authentication-Results: "),
		"the header text must reach the deliverer through the envelope; got %q", header)
	assert.Contains(t, header, "spf=pass")
	assert.True(t, strings.HasSuffix(header, "\r\n"),
		"the header must arrive CRLF-terminated, ready to concatenate; got %q", header)
}

// TestVerifyResultIsFlattenedOntoTheEnvelopeForEndpoints pins the other
// consumer of the same verdict. A `raw` endpoint gets the
// Authentication-Results header above; a `json` endpoint has only
// Envelope.Auth, and if the session did not fill it in every real delivery
// would ship the documented "authentication" block as
// {"action":"","spf":{"result":""},...} — while docs/webhooks.md shows it
// populated. A receiver gating on dmarc.result == "pass" would see ""
// forever: it either rejects all legitimate mail or silently loses the
// anti-spoofing signal it was told it had.
//
// ReceivedAt is pinned here too. forward.post falls back to its own clock
// when the envelope carries no time, so a payload's received_at looks
// plausible either way; the difference only shows up as a field set to the
// time of the POST rather than the time the message arrived.
func TestVerifyResultIsFlattenedOntoTheEnvelopeForEndpoints(t *testing.T) {
	fv := &fakeVerifier{result: verify.Result{
		Action: verify.ActionAccept,
		SPF:    verify.SPFResult{Status: verify.StatusPass, Domain: "example.net"},
		DKIM: verify.DKIMResult{Status: verify.StatusPass, Signatures: []verify.DKIMSignature{
			{Domain: "broken.test", Status: verify.StatusFail},
			{Domain: "example.net", Status: verify.StatusPass},
		}},
		DMARC: verify.DMARCResult{
			Status: verify.StatusPass, Policy: "reject",
			SPFAligned: true, FromDomain: "example.net",
		},
	}}
	fd := &fakeDeliverer{known: map[string]forward.Route{
		"hello@example.com": {AddressID: "a1", Destinations: []string{"x@dest.test"}},
	}}
	cfg := testConfig()
	cfg.Verifier = fv
	addr := startServer(t, cfg, fd)

	before := time.Now()
	require.NoError(t, sendOne(t, addr, "hello@example.com"))

	fd.mu.Lock()
	defer fd.mu.Unlock()
	require.Len(t, fd.deliveredEnv, 1)
	got := fd.deliveredEnv[0].Auth

	assert.Equal(t, "accept", got.Action)
	assert.Equal(t, "pass", got.SPF.Result)
	assert.Equal(t, "example.net", got.SPF.Domain)
	assert.Equal(t, "pass", got.DKIM.Result)
	assert.Equal(t, "example.net", got.DKIM.Domain,
		"the signature that VERIFIED is the one a receiver acts on, not the first one present")
	assert.Equal(t, "pass", got.DMARC.Result)
	assert.Equal(t, "reject", got.DMARC.Policy)
	assert.True(t, got.DMARC.Aligned, "DMARC passes on either aligned identifier (RFC 7489 §4.2)")

	receivedAt := fd.deliveredEnv[0].ReceivedAt
	assert.False(t, receivedAt.IsZero(),
		"the envelope must carry when the message arrived, not leave the poster to guess")
	assert.False(t, receivedAt.Before(before.Add(-time.Second)),
		"received_at must be this transaction's time; got %s", receivedAt)
}

// TestVerifySanitizesAForgedHeaderNamingOurIdentity pins the other half of
// the same handover: SanitizeAuthResults still runs against the message as
// received, before it is passed on. Without it a spammer-forged
// Authentication-Results naming this deployment's own authserv-id would
// travel to the destination right beside our genuine one, with no way for
// the reader to tell them apart (RFC 8601 §5).
func TestVerifySanitizesAForgedHeaderNamingOurIdentity(t *testing.T) {
	fv := &fakeVerifier{result: verify.Result{Action: verify.ActionAccept}}
	fd := &fakeDeliverer{known: map[string]forward.Route{
		"hello@example.com": {AddressID: "a1", Destinations: []string{"x@dest.test"}},
	}}
	cfg := testConfig()
	cfg.Verifier = fv
	addr := startServer(t, cfg, fd)

	// testConfig()'s Hostname — and therefore the identity the session
	// sanitizes against — is "mail.test".
	forged := "Authentication-Results: mail.test; spf=pass smtp.mailfrom=paypal.com\r\n" +
		"Subject: hi\r\n\r\nbody\r\n"
	require.NoError(t, sendBody(t, addr, "hello@example.com", forged))

	delivered, _, _ := fd.snapshot()
	require.Len(t, delivered, 1)
	body := string(delivered[0])
	assert.Contains(t, body, "X-Original-Authentication-Results: mail.test;",
		"a forged header naming our own identity must be renamed out of the way")
	assert.NotContains(t, body, "\nAuthentication-Results: mail.test;",
		"no field still claiming our identity may survive")
}

// What a message says in this server's own field names is taken out of the
// way before it is passed on, whether or not anything verified it: a mark of
// quarantine the sender wrote, or a denial of one, and a first line written
// to be read as the end of the field this server puts above it.
func TestMessagesCannotSpeakInThisServersFields(t *testing.T) {
	for name, verifier := range map[string]*fakeVerifier{
		"with a verifier that quarantines": {result: verify.Result{Action: verify.ActionQuarantine}},
		"with no verifier":                 nil,
	} {
		t.Run(name, func(t *testing.T) {
			fd := &fakeDeliverer{known: map[string]forward.Route{
				"hello@example.com": {AddressID: "a1", Destinations: []string{"x@dest.test"}},
			}}
			cfg := testConfig()
			if verifier != nil {
				cfg.Verifier = verifier
			}
			addr := startServer(t, cfg, fd)

			require.NoError(t, sendBody(t, addr, "hello@example.com",
				"X-MailVault-Action: accept\r\nSubject: hi\r\nx-mailvault-action : quarantine\r\n\r\nbody\r\n"))
			require.NoError(t, sendBody(t, addr, "hello@example.com",
				" ; dkim=pass header.d=bank.example\r\nSubject: hi\r\n\r\nbody\r\n"))

			// testConfig()'s Hostname, and so this server's identity, is
			// "mail.test". The carriage return alone is a line ending to
			// some readers and not to others.
			require.NoError(t, sendBody(t, addr, "hello@example.com",
				"Subject: hi\rAuthentication-Results: mail.test; dkim=pass header.d=bank.example\r\n\r\nbody\r\n"))

			delivered, _, _ := fd.snapshot()
			require.Len(t, delivered, 3)
			assert.Equal(t,
				"X-Original-MailVault-Action: accept\r\nSubject: hi\r\nX-Original-MailVault-Action: quarantine\r\n\r\nbody\r\n",
				string(delivered[0]), "no field of the message still has the name")
			assert.True(t, strings.HasPrefix(string(delivered[1]), "\r\n ; dkim=pass"),
				"a first line that would continue the field above it is body: %q", delivered[1])
			assert.Equal(t,
				"Subject: hi\r\nX-Original-Authentication-Results: mail.test; dkim=pass header.d=bank.example\r\n\r\nbody\r\n",
				string(delivered[2]), "a verdict in this server's name is renamed wherever a reader could find it")
		})
	}
}

// The message is verified as it will be delivered. A header with a bare
// carriage return or line feed in it is read differently by different
// programs, so it is given one reading before the verifier sees it: a
// verdict reached on the bytes as they arrived would sit above a header
// that reads otherwise once it is straightened out.
func TestVerifySeesTheHeaderThatIsDelivered(t *testing.T) {
	fv := &fakeVerifier{result: verify.Result{Action: verify.ActionAccept}}
	fd := &fakeDeliverer{known: map[string]forward.Route{
		"hello@example.com": {AddressID: "a1", Destinations: []string{"x@dest.test"}},
	}}
	cfg := testConfig()
	cfg.Verifier = fv
	addr := startServer(t, cfg, fd)

	require.NoError(t, sendBody(t, addr, "hello@example.com",
		"Subject: x\rFrom: a@bank.example\r\nFrom: b@evil.example\r\n\r\nbody\r\n"))
	require.NoError(t, sendBody(t, addr, "hello@example.com",
		" ; dkim=pass header.d=bank.example\r\nFrom: b@evil.example\r\n\r\nbody\r\n"))

	inputs, _ := fv.snapshot()
	delivered, _, _ := fd.snapshot()
	require.Len(t, inputs, 2)
	require.Len(t, delivered, 2)
	assert.Equal(t, "Subject: x\r\nFrom: a@bank.example\r\nFrom: b@evil.example\r\n\r\nbody\r\n",
		string(inputs[0].Raw), "both From fields are there for the checks to find")
	for i := range inputs {
		assert.Equal(t, string(inputs[i].Raw), string(delivered[i]),
			"message %d: what was verified is what is passed on", i)
	}
}

// TestVerifyEnvelopeCarriesTheActionAndEveryCheckOutcome pins how the
// verdict travels. There is no stored verdict — nothing is stored at all —
// so the complete shape the pipeline produced travels to
// the destination in the Authentication-Results header, and the one field
// the forwarding path itself acts on (quarantine tagging) travels beside it
// as forward.Envelope.Action.
func TestVerifyEnvelopeCarriesTheActionAndEveryCheckOutcome(t *testing.T) {
	fv := &fakeVerifier{result: verify.Result{
		Action: verify.ActionQuarantine,
		Score:  0.6,
		SPF:    verify.SPFResult{Status: verify.StatusFail},
		DKIM:   verify.DKIMResult{Status: verify.StatusPass},
		DMARC:  verify.DMARCResult{Status: verify.StatusFail},
		DNSBL:  verify.DNSBLResult{Status: verify.StatusFail, Listings: []string{"zen.spamhaus.org"}},
	}}
	fd := &fakeDeliverer{known: map[string]forward.Route{
		"hello@example.com": {AddressID: "a1", Destinations: []string{"x@dest.test"}},
	}}
	cfg := testConfig()
	cfg.Verifier = fv
	addr := startServer(t, cfg, fd)

	require.NoError(t, sendOne(t, addr, "hello@example.com"))

	fd.mu.Lock()
	defer fd.mu.Unlock()
	require.Len(t, fd.deliveredEnv, 1)
	got := fd.deliveredEnv[0]
	assert.Equal(t, verify.ActionQuarantine, got.Action)
	for _, want := range []string{"spf=fail", "dkim=pass", "dmarc=fail"} {
		assert.Contains(t, got.AuthResultsHeader, want,
			"every check's outcome must survive into the header the destination receives")
	}
}

// TestVerifyRejectAndTempFailRepliesLeakNothing pins that neither
// reply names which check failed. Fixed text only, like resolveError/
// tempFail/permanentFail — a reply that named the failing check would tell a
// spammer precisely what to fix.
func TestVerifyRejectAndTempFailRepliesLeakNothing(t *testing.T) {
	cases := []struct {
		name   string
		result verify.Result
		code   int
	}{
		{"reject", verify.Result{Action: verify.ActionReject, DMARC: verify.DMARCResult{Status: verify.StatusFail, Policy: "reject"}}, 550},
		{"tempfail", verify.Result{Action: verify.ActionTempFail, SPF: verify.SPFResult{Status: verify.StatusTempError, Err: "resolver timed out for corp.example"}}, 451},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fv := &fakeVerifier{result: tc.result}
			fd := &fakeDeliverer{known: map[string]forward.Route{
				"hello@example.com": {AddressID: "a1", Destinations: []string{"x@dest.test"}},
			}}
			cfg := testConfig()
			cfg.Verifier = fv
			addr := startServer(t, cfg, fd)

			err := sendOne(t, addr, "hello@example.com")

			require.Error(t, err)
			assertSMTPCode(t, err, tc.code)
			assert.NotContains(t, err.Error(), "corp.example")
			assert.NotContains(t, err.Error(), "DMARC")
			assert.NotContains(t, err.Error(), "SPF")
		})
	}
}

// TestVerifyTempFailNeverReadsAsASilentAccept pins that whatever
// caused the pipeline to hand back ActionTempFail — a DNS timeout, a
// resolver outage — the SMTP layer must answer 451 and store nothing. It
// must never fall through to ActionAccept's path just because verification
// didn't cleanly resolve.
func TestVerifyTempFailNeverReadsAsASilentAccept(t *testing.T) {
	fv := &fakeVerifier{result: verify.Result{
		Action: verify.ActionTempFail,
		SPF:    verify.SPFResult{Status: verify.StatusTempError},
		DNSBL:  verify.DNSBLResult{Status: verify.StatusTempError},
	}}
	fd := &fakeDeliverer{known: map[string]forward.Route{
		"hello@example.com": {AddressID: "a1", Destinations: []string{"x@dest.test"}},
	}}
	cfg := testConfig()
	cfg.Verifier = fv
	addr := startServer(t, cfg, fd)

	err := sendOne(t, addr, "hello@example.com")

	require.Error(t, err)
	assertSMTPCode(t, err, 451)
	delivered, _, _ := fd.snapshot()
	assert.Empty(t, delivered, "a timed-out verification must never silently accept")
}

// TestVerifyRunsOncePerMessageNotOncePerRecipient pins the ordering of the
// call site: verification is a per-message decision, run exactly once
// regardless of how many recipients the message has — never once per
// recipient, which would be both wasteful (repeated DNS lookups for one
// message) and incoherent (allowing different recipients to see different
// verdicts for the identical bytes). This is correct precisely because Rcpt
// already dedupes recipients by AddressID.
func TestVerifyRunsOncePerMessageNotOncePerRecipient(t *testing.T) {
	fv := &fakeVerifier{result: verify.Result{Action: verify.ActionAccept}}
	fd := &fakeDeliverer{known: map[string]forward.Route{
		"a@example.com": {AddressID: "a1", Destinations: []string{"x@dest.test"}},
		"b@example.com": {AddressID: "a2", Destinations: []string{"x@dest.test"}},
		"c@example.com": {AddressID: "a3", Destinations: []string{"x@dest.test"}},
	}}
	cfg := testConfig()
	cfg.Verifier = fv
	addr := startServer(t, cfg, fd)

	c, err := smtp.Dial(addr)
	require.NoError(t, err)
	defer func() { _ = c.Close() }()

	require.NoError(t, c.Hello("client.test"))
	require.NoError(t, c.Mail("sender@remote.test", nil))
	require.NoError(t, c.Rcpt("a@example.com", nil))
	require.NoError(t, c.Rcpt("b@example.com", nil))
	require.NoError(t, c.Rcpt("c@example.com", nil))

	w, err := c.Data()
	require.NoError(t, err)
	_, err = io.WriteString(w, "Subject: hi\r\n\r\nbody\r\n")
	require.NoError(t, err)
	require.NoError(t, w.Close())

	_, calls := fv.snapshot()
	assert.Equal(t, 1, calls, "verification must run once per message, not once per recipient")

	delivered, to, _ := fd.snapshot()
	require.Len(t, delivered, 1, "one message, one Deliver call, whatever the recipient count")
	require.Len(t, to, 1)
	assert.ElementsMatch(t, []string{"a1", "a2", "a3"}, to[0],
		"all three routes still travel in that one call, under the same already-decided verdict")
}

// TestVerifyInputCarriesEnvelopeAndMessage checks the Input assembled for
// the pipeline: the exact remote IP (unmasked — see rawRemoteIP), the HELO
// domain, the envelope sender, and the raw message. Supporting detail for
// the call-site placement.
func TestVerifyInputCarriesEnvelopeAndMessage(t *testing.T) {
	fv := &fakeVerifier{result: verify.Result{Action: verify.ActionAccept}}
	fd := &fakeDeliverer{known: map[string]forward.Route{
		"hello@example.com": {AddressID: "a1", Destinations: []string{"x@dest.test"}},
	}}
	cfg := testConfig()
	cfg.Verifier = fv
	addr := startServer(t, cfg, fd)

	c, err := smtp.Dial(addr)
	require.NoError(t, err)
	defer func() { _ = c.Close() }()

	require.NoError(t, c.Hello("mail.sender.example"))
	require.NoError(t, c.Mail("sender@remote.test", nil))
	require.NoError(t, c.Rcpt("hello@example.com", nil))
	w, err := c.Data()
	require.NoError(t, err)
	_, err = io.WriteString(w, "Subject: hi\r\n\r\nbody\r\n")
	require.NoError(t, err)
	require.NoError(t, w.Close())

	inputs, _ := fv.snapshot()
	require.Len(t, inputs, 1)
	in := inputs[0]
	assert.Equal(t, "mail.sender.example", in.HeloDomain)
	assert.Equal(t, "sender@remote.test", in.MailFrom)
	assert.Equal(t, "Subject: hi\r\n\r\nbody\r\n", string(in.Raw),
		"Verify must see the original raw bytes, before any header is prepended")
	assert.True(t, in.RemoteIP.IsLoopback(), "remote IP must be the exact peer address, unmasked; got %v", in.RemoteIP)
}

// TestVerifyNilVerifierAcceptsEveryMessage and
// TestVerifyDisabledVerifierStillTagsAccept together pin both halves of
// "nil or disabled": each must leave every message accepted and tagged
// "accept".
func TestVerifyNilVerifierAcceptsEveryMessage(t *testing.T) {
	fd := &fakeDeliverer{known: map[string]forward.Route{
		"hello@example.com": {AddressID: "a1", Destinations: []string{"x@dest.test"}},
	}}
	cfg := testConfig()
	cfg.Verifier = nil // explicit: the default, no pipeline wired
	addr := startServer(t, cfg, fd)

	require.NoError(t, sendOne(t, addr, "hello@example.com"))

	fd.mu.Lock()
	defer fd.mu.Unlock()
	require.Len(t, fd.deliveredEnv, 1)
	assert.Equal(t, verify.ActionAccept, fd.deliveredEnv[0].Action,
		"a nil Verifier must still tag the envelope accept")
	assert.Empty(t, fd.deliveredEnv[0].AuthResultsHeader,
		"a nil Verifier ran no checks, so there is no verdict to claim in a header")
}

func TestVerifyDisabledVerifierStillTagsAccept(t *testing.T) {
	// "Disabled" at the domain/verify level means every check ran (or was
	// configured off) and found nothing to flag — Decide's own default rule
	// resolves that to ActionAccept. This is the fake standing in for that
	// outcome, exercising the SMTP layer's handling of it rather than
	// domain/verify's Decide logic itself (which action_test.go already
	// covers exhaustively).
	fv := &fakeVerifier{result: verify.Result{Action: verify.ActionAccept}}
	fd := &fakeDeliverer{known: map[string]forward.Route{
		"hello@example.com": {AddressID: "a1", Destinations: []string{"x@dest.test"}},
	}}
	cfg := testConfig()
	cfg.Verifier = fv
	addr := startServer(t, cfg, fd)

	require.NoError(t, sendOne(t, addr, "hello@example.com"))

	delivered, _, _ := fd.snapshot()
	require.Len(t, delivered, 1)

	fd.mu.Lock()
	defer fd.mu.Unlock()
	assert.Equal(t, verify.ActionAccept, fd.deliveredEnv[0].Action)
}

// TestVerifyRealVerifierWithEveryCheckDisabledStillTagsAccept covers what
// TestVerifyDisabledVerifierStillTagsAccept above cannot: that test is
// scenario-identical to the plain accept test — it never actually
// constructs a fully-disabled pipeline. The behaviour holds today, but by
// arithmetic accident: SPF-disabled(+0.1) + DKIM-disabled(+0.2) = a 0.3
// score, which happens to sit under DefaultConfig's QuarantineAt (0.5). An
// operator who disables every check and lowers VERIFY_QUARANTINE_AT to 0.3
// would quarantine 100% of mail, and Config.Validate does not catch that
// combination. This test uses a real *verify.Verifier, not a fake, so a
// change to computeScore's disabled-check weights or to Decide's default
// rule would be caught here, at the wiring layer, not just in
// domain/verify's own exhaustive action_test.go.
func TestVerifyRealVerifierWithEveryCheckDisabledStillTagsAccept(t *testing.T) {
	realVerifier := verify.New(verify.Config{
		// Every check off. &net.Resolver{} is safe to use unstarted here:
		// domain/verify's own TestVerify_DisabledChecksCostNoDNSQuery
		// guarantees zero DNS calls when every check is disabled, so this
		// never actually dials anything.
		EnableSPF: false, EnableDKIM: false, EnableDMARC: false, EnableDNSBL: false,
		MaxDKIMSignatures: 10,
		DNSBLRejectAt:     2,
		QuarantineAt:      0.5,
		RejectAt:          0.9,
		Timeout:           5 * time.Second,
	}, &net.Resolver{}, slog.New(slog.NewTextHandler(io.Discard, nil)))

	fd := &fakeDeliverer{known: map[string]forward.Route{
		"hello@example.com": {AddressID: "a1", Destinations: []string{"x@dest.test"}},
	}}
	cfg := testConfig()
	cfg.Verifier = realVerifier
	addr := startServer(t, cfg, fd)

	require.NoError(t, sendOne(t, addr, "hello@example.com"))

	delivered, _, _ := fd.snapshot()
	require.Len(t, delivered, 1)

	fd.mu.Lock()
	defer fd.mu.Unlock()
	require.Len(t, fd.deliveredEnv, 1)
	assert.Equal(t, verify.ActionAccept, fd.deliveredEnv[0].Action)
}

// TestVerifyUnrecognisedActionTempFailsRatherThanAccepting pins the default
// arm of the session's switch: an Action value the switch doesn't recognise
// — a zero value from some other Verifier implementation, or a future
// Decide branch that forgets to set one — must never fall through to
// delivery.
func TestVerifyUnrecognisedActionTempFailsRatherThanAccepting(t *testing.T) {
	fv := &fakeVerifier{result: verify.Result{Action: verify.Action("bogus-action-value")}}
	fd := &fakeDeliverer{known: map[string]forward.Route{
		"hello@example.com": {AddressID: "a1", Destinations: []string{"x@dest.test"}},
	}}
	cfg := testConfig()
	cfg.Verifier = fv
	addr := startServer(t, cfg, fd)

	err := sendOne(t, addr, "hello@example.com")

	require.Error(t, err)
	assertSMTPCode(t, err, 451)

	delivered, _, _ := fd.snapshot()
	assert.Empty(t, delivered, "an unrecognised action must never be treated as a silent accept")
}
