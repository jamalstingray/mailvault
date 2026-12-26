package daemon

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"filippo.io/age"
	"github.com/emersion/go-smtp"
	"github.com/mailvault/mailvault/app/api"
	"github.com/mailvault/mailvault/domain/account"
	"github.com/mailvault/mailvault/domain/forward"
	"github.com/mailvault/mailvault/domain/routing"
	"github.com/mailvault/mailvault/domain/verify"
	"github.com/mailvault/mailvault/gateways/repository/pg"
	"github.com/mailvault/mailvault/internal/testpg"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestEndToEndForwardsByteIdentical is the executable proof of the product's
// central claim now that this is a forwarding server: a real
// message crosses a real socket, is looked up in a real database, and
// arrives at the relay with the original bytes untouched — only trace
// headers added in front of them.
//
// "Untouched" is asserted against the WHOLE tail of the relayed message, not
// by searching for a substring: a body that had been re-encoded, re-folded,
// or had a header rewritten somewhere in the middle would still contain
// plenty of matching substrings.
func TestEndToEndForwardsByteIdentical(t *testing.T) {
	if testing.Short() {
		t.Skip("requires docker")
	}

	pool, _ := testpg.Start(t)

	domainID := seedDomain(t, pool, "example.com")
	seedAlias(t, pool, domainID, "hello", "me@dest.test")

	relay := &fakeRelay{}
	addr, logs := startDaemonSMTP(t, pool, relay)

	// Distinctive tokens, so the log scan below has something unambiguous to
	// look for.
	raw := "From: cfo@corp.example\r\n" +
		"To: hello@example.com\r\n" +
		"Subject: quarterly-numbers\r\n" +
		"\r\n" +
		"revenue was 4.2M and the acquisition closes friday\r\n"

	c, err := smtp.Dial(addr)
	require.NoError(t, err)
	require.NoError(t, c.Hello("client.test"))
	require.NoError(t, c.Mail("cfo@corp.example", nil))
	require.NoError(t, c.Rcpt("Hello@Example.COM", nil)) // mixed case must still resolve
	w, err := c.Data()
	require.NoError(t, err)
	_, err = io.WriteString(w, raw)
	require.NoError(t, err)
	require.NoError(t, w.Close())
	require.NoError(t, c.Quit())

	sends := relay.snapshot()
	require.Len(t, sends, 1, "one inbound message must produce exactly one relay transaction")
	assert.Equal(t, []string{"me@dest.test"}, sends[0].to)
	assert.Equal(t, "bounces@mail.test", sends[0].from,
		"forwarded mail leaves with our bounce address as the envelope sender, not the original one")

	relayed := string(sends[0].raw)
	require.True(t, strings.HasSuffix(relayed, raw),
		"the original message must be relayed byte for byte; got %q", relayed)

	// Nothing but one Received: line in front of it. No verifier runs in this
	// test, so an Authentication-Results header here would be one we invented.
	prefix := relayed[:len(relayed)-len(raw)]
	assert.True(t, strings.HasPrefix(prefix, "Received: from client.test ("),
		"the only prepended field must be our Received: trace line; got %q", prefix)
	assert.Equal(t, 1, strings.Count(prefix, "\r\n"),
		"exactly one header field may be prepended with no verifier configured; got %q", prefix)
	assert.Contains(t, prefix, "by mail.test (MailVault) with ESMTP for hello@example.com;")

	// The logging discipline: nothing derived from the message
	// may reach the logs, whether it came from this daemon's own log lines or
	// from go-smtp's machinery underneath it.
	logText := logs.String()
	require.NotEmpty(t, logText,
		"the log buffer must actually have captured something, or the scan below proves nothing")
	assert.Contains(t, logText, "message forwarded",
		"sanity check: forward.Deliver's own log line should be in here somewhere")
	for _, secret := range []string{
		"quarterly-numbers", "cfo@corp.example", "revenue was 4.2M",
		"acquisition closes friday", "me@dest.test",
	} {
		assert.NotContains(t, logText, secret, "the log output must not contain %q", secret)
	}
}

func TestEndToEndUnknownRecipientIsRejectedAndRelaysNothing(t *testing.T) {
	if testing.Short() {
		t.Skip("requires docker")
	}

	pool, _ := testpg.Start(t)

	// A verified domain with no aliases and no catch-all.
	seedDomain(t, pool, "example.com")

	relay := &fakeRelay{}
	addr, _ := startDaemonSMTP(t, pool, relay)

	c, err := smtp.Dial(addr)
	require.NoError(t, err)
	defer func() { _ = c.Close() }()

	require.NoError(t, c.Hello("client.test"))
	require.NoError(t, c.Mail("spammer@remote.test", nil))

	// A dictionary attack against a domain with no catch-all. Every attempt
	// must be refused at RCPT TO — before a byte of DATA crosses the wire,
	// which is the entire point of resolving there.
	for _, lp := range []string{"admin", "info", "sales", "root", "postmaster"} {
		err := c.Rcpt(lp+"@example.com", nil)
		require.Error(t, err, "recipient %s", lp)
		assertSMTPCode(t, err, 550, lp)
	}

	assert.Empty(t, relay.snapshot(), "a rejected recipient must cost no outbound transaction")
}

// TestEndToEndCatchAllPostsToTheCatchAllEndpoint drives an unmatched local
// part through a catch-all, which delivers to endpoints only: one POST, and
// nothing relayed out of our IPs.
func TestEndToEndCatchAllPostsToTheCatchAllEndpoint(t *testing.T) {
	if testing.Short() {
		t.Skip("requires docker")
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	identity, err := age.GenerateX25519Identity()
	require.NoError(t, err)

	endpointSrv, posts := endpointServer(t)

	pool, dsn := testpg.Start(t)
	domainID := seedDomain(t, pool, "example.test")
	seedAddressWithEndpoint(t, pool, domainID, nil, endpointSrv.URL, identity.Recipient().String())

	d, err := build(ctx, webhookE2EConfig(dsn))
	require.NoError(t, err)
	defer d.pool.Close()
	defer func() { _ = d.httpLn.Close() }()

	done := make(chan error, 1)
	go func() { done <- d.smtpSrv.Serve(d.smtpLn) }()
	t.Cleanup(func() {
		shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer shutdownCancel()
		_ = d.smtpSrv.Shutdown(shutdownCtx)
		assert.NoError(t, <-done, "Serve should return nil after Shutdown")
	})

	raw := "From: cfo@corp.example\r\n" +
		"To: whoever@example.test\r\n" +
		"Subject: for-nobody-in-particular\r\n" +
		"\r\n" +
		"catch-all body\r\n"
	require.NoError(t, sendMessageFrom(t, d.smtpLn.Addr().String(), "cfo@corp.example", "whoever@example.test", raw))

	got := posts()
	require.Len(t, got, 1, "an unmatched local part must post once to the catch-all's endpoint")

	r, err := age.Decrypt(bytes.NewReader(got[0].body), identity)
	require.NoError(t, err)
	plain, err := io.ReadAll(r)
	require.NoError(t, err)
	var payload struct {
		Recipient   string `json:"recipient"`
		ViaCatchAll bool   `json:"via_catch_all"`
	}
	require.NoError(t, json.Unmarshal(plain, &payload))
	assert.Equal(t, "whoever@example.test", payload.Recipient)
	assert.True(t, payload.ViaCatchAll)

	// The unmatched local part must not have created an addresses row: a
	// dictionary attack against a catch-all domain would otherwise inflate
	// the table without bound.
	var addressCount int
	require.NoError(t, pool.QueryRow(ctx, `SELECT count(*) FROM addresses`).Scan(&addressCount))
	assert.Equal(t, 1, addressCount, "only the catch-all")
}

// TestEndToEndQuarantinedMessageIsForwardedWithActionHeader is the executable
// proof that quarantine means forwarded and tagged, never dropped. If the
// session wired ActionQuarantine to skip delivery (the most likely mistake),
// the relay would see nothing.
func TestEndToEndQuarantinedMessageIsForwardedWithActionHeader(t *testing.T) {
	if testing.Short() {
		t.Skip("requires docker")
	}

	pool, _ := testpg.Start(t)

	domainID := seedDomain(t, pool, "example.com")
	seedAlias(t, pool, domainID, "hello", "me@dest.test")

	// "bad.test" publishes "v=spf1 -all": the connecting address (loopback)
	// matches no allowed mechanism, so SPF hard-fails — a real, non-None
	// verdict, which is what makes CheckSPF put smtp.mailfrom=/smtp.helo=
	// into the header at all (a disabled or record-less check is omitted
	// entirely, see authres.go). "_dmarc.bad.test" publishes "p=quarantine"
	// with the From header's domain matching MAIL FROM's, so neither
	// identifier aligns (SPF failed, DKIM never signed) and DMARC evaluates
	// to a fail against a published quarantine policy — Decide's rule 6
	// fires directly on that, independent of the score. The one DNSBL
	// domain-zone listing stays under DNSBLRejectAt (2), so rule 1 never
	// preempts rule 6 with an outright reject.
	resolver := &fakeVerifyResolver{
		txt: map[string][]string{
			"bad.test":        {"v=spf1 -all"},
			"_dmarc.bad.test": {"v=DMARC1; p=quarantine"},
		},
		ipAddr: map[string][]net.IPAddr{
			"bad.test.dbl-q.test.invalid": {{IP: net.ParseIP("127.0.0.2")}},
		},
	}
	v := verify.New(verify.Config{
		EnableSPF:         true,
		EnableDMARC:       true,
		EnableDNSBL:       true,
		DNSBLDomainZones:  []string{"dbl-q.test.invalid"},
		DNSBLRejectAt:     2,
		MaxDKIMSignatures: 10,
		QuarantineAt:      0.5,
		RejectAt:          0.9,
		Timeout:           5 * time.Second,
	}, resolver, slog.New(slog.NewTextHandler(io.Discard, nil)))

	relay := &fakeRelay{}
	addr, logs := startDaemonSMTPWithVerifier(t, pool, relay, v)

	raw := "From: spammer@bad.test\r\n" +
		"To: hello@example.com\r\n" +
		"Subject: quarantine-me\r\n" +
		"\r\n" +
		"this message should be tagged, not dropped\r\n"

	c, err := smtp.Dial(addr)
	require.NoError(t, err)
	require.NoError(t, c.Hello("client.test"))
	require.NoError(t, c.Mail("spammer@bad.test", nil))
	require.NoError(t, c.Rcpt("hello@example.com", nil))
	w, err := c.Data()
	require.NoError(t, err)
	_, err = io.WriteString(w, raw)
	require.NoError(t, err)
	require.NoError(t, w.Close(),
		"a quarantined message must still be accepted at the SMTP level, not rejected")
	require.NoError(t, c.Quit())

	sends := relay.snapshot()
	require.Len(t, sends, 1, "a quarantined message must still be forwarded — never dropped")

	relayed := string(sends[0].raw)
	require.True(t, strings.HasSuffix(relayed, raw),
		"tagging must not alter the message itself")

	prefix := relayed[:len(relayed)-len(raw)]
	assert.Contains(t, prefix, "X-MailVault-Action: quarantine\r\n",
		"the destination's own filters need the verdict as a header it can act on")
	assert.Contains(t, prefix, "Authentication-Results: mail.test;",
		"our genuine verdict must travel with the message, under our Received: line")
	assert.Contains(t, prefix, "spf=fail")
	assert.Contains(t, prefix, "dmarc=fail")
	assert.True(t, strings.HasPrefix(prefix, "Received: "),
		"RFC 5321 §4.4: the newest trace field goes on top; got %q", prefix)

	// The logging discipline applied to the header's own
	// content, which is the half TestEndToEndForwardsByteIdentical can never
	// cover: that test runs with no verifier, so it never produces an
	// Authentication-Results header at all, and therefore cannot prove that
	// smtp.mailfrom= and smtp.helo= — the most attacker-influenced strings
	// the pipeline handles — stay out of the logs. They must exist only in
	// the relayed bytes asserted above, never in a log line.
	logText := logs.String()
	require.NotEmpty(t, logText,
		"the log buffer must actually have captured something, or the scan below proves nothing")
	assert.Contains(t, logText, "message forwarded",
		"sanity check: forward.Deliver's own log line should be in here somewhere")
	for _, secret := range []string{
		"smtp.mailfrom=", "smtp.helo=", "Authentication-Results",
		"spammer@bad.test", "client.test", "quarantine-me",
		"this message should be tagged", "me@dest.test",
	} {
		assert.NotContains(t, logText, secret, "the log output must not contain %q", secret)
	}
}

func TestEndToEndRejectedMessageYields550AndRelaysNothing(t *testing.T) {
	if testing.Short() {
		t.Skip("requires docker")
	}

	pool, _ := testpg.Start(t)

	domainID := seedDomain(t, pool, "example.com")
	seedAlias(t, pool, domainID, "hello", "me@dest.test")

	// Two independent DNSBL domain-zone listings meets DNSBLRejectAt (2),
	// which Decide's rule 1 outranks every other rule with — including the
	// score, which is never even consulted once this rule matches.
	resolver := &fakeVerifyResolver{ipAddr: map[string][]net.IPAddr{
		"bad.test.dbl-r1.test.invalid": {{IP: net.ParseIP("127.0.0.2")}},
		"bad.test.dbl-r2.test.invalid": {{IP: net.ParseIP("127.0.0.2")}},
	}}
	v := verify.New(verify.Config{
		EnableDNSBL:       true,
		DNSBLDomainZones:  []string{"dbl-r1.test.invalid", "dbl-r2.test.invalid"},
		DNSBLRejectAt:     2,
		MaxDKIMSignatures: 10,
		QuarantineAt:      0.5,
		RejectAt:          0.9,
		Timeout:           5 * time.Second,
	}, resolver, slog.New(slog.NewTextHandler(io.Discard, nil)))

	relay := &fakeRelay{}
	addr, logs := startDaemonSMTPWithVerifier(t, pool, relay, v)

	c, err := smtp.Dial(addr)
	require.NoError(t, err)
	defer func() { _ = c.Close() }()

	require.NoError(t, c.Hello("client.test"))
	require.NoError(t, c.Mail("spammer@bad.test", nil))
	require.NoError(t, c.Rcpt("hello@example.com", nil))
	w, err := c.Data()
	require.NoError(t, err)
	// Distinctive tokens, so the log scan below has something unambiguous to
	// look for — a generic "Subject: hi" body would make the scan vacuous.
	_, err = io.WriteString(w, "Subject: reject-me-please\r\n\r\nthe numbers are 7.4M\r\n")
	require.NoError(t, err)
	err = w.Close()

	require.Error(t, err)
	assertSMTPCode(t, err, 550, "hello@example.com")

	assert.Empty(t, relay.snapshot(), "a rejected message must never be relayed onward")

	// A refused message must be as quiet in the logs as a forwarded one:
	// the rejection line carries the score and nothing else (the discipline
	// of the fixed reply text, applied to what we write down rather than
	// what we reply).
	logText := logs.String()
	require.NotEmpty(t, logText,
		"the log buffer must actually have captured something, or the scan below proves nothing")
	assert.Contains(t, logText, "message rejected by verification",
		"sanity check: the session's own rejection line should be in here somewhere")
	for _, secret := range []string{
		"smtp.mailfrom=", "smtp.helo=", "spammer@bad.test",
		"reject-me-please", "the numbers are 7.4M",
	} {
		assert.NotContains(t, logText, secret, "the log output must not contain %q", secret)
	}
}

// TestEndToEndRelayPermanentFailureYields554 pins the reply a sender gets
// when the relay itself refuses permanently. 451 here would make the sender
// retry a hopeless message for the life of its queue.
func TestEndToEndRelayPermanentFailureYields554(t *testing.T) {
	if testing.Short() {
		t.Skip("requires docker")
	}

	pool, _ := testpg.Start(t)

	domainID := seedDomain(t, pool, "example.com")
	seedAlias(t, pool, domainID, "hello", "me@dest.test")

	relay := &fakeRelay{outcomes: func(to []string) []forward.Outcome {
		out := make([]forward.Outcome, len(to))
		for i, d := range to {
			out[i] = forward.Outcome{
				Destination: d,
				Err:         &forward.RelayError{Code: 550, Permanent: true, Msg: "no such user"},
			}
		}
		return out
	}}
	addr, logs := startDaemonSMTP(t, pool, relay)

	err := sendMessage(t, addr, "hello@example.com", "Subject: hi\r\n\r\nbody\r\n")

	require.Error(t, err)
	assertSMTPCode(t, err, 554, "hello@example.com")

	// Fixed reply text, cause in the log (the same discipline the
	// verification replies follow, applied to the relay): the reply must not
	// echo the relay's own message back at a sender we have not
	// authenticated.
	assert.NotContains(t, err.Error(), "no such user")
	assert.Contains(t, logs.String(), "delivery failed")
}

// TestEndToEndTwoAliasesOneDestinationRelaysOnce pins the deduplication that
// makes one Deliver call per DATA worth having: two aliases pointing at the
// same mailbox must produce one outbound transaction naming that mailbox
// once, not a duplicate copy of the message for each alias.
func TestEndToEndTwoAliasesOneDestinationRelaysOnce(t *testing.T) {
	if testing.Short() {
		t.Skip("requires docker")
	}

	pool, _ := testpg.Start(t)

	domainID := seedDomain(t, pool, "example.com")
	seedAlias(t, pool, domainID, "sales", "team@dest.test")
	seedAlias(t, pool, domainID, "support", "team@dest.test")

	relay := &fakeRelay{}
	addr, _ := startDaemonSMTP(t, pool, relay)

	raw := "Subject: one copy please\r\n\r\nbody\r\n"

	c, err := smtp.Dial(addr)
	require.NoError(t, err)
	defer func() { _ = c.Close() }()

	require.NoError(t, c.Hello("client.test"))
	require.NoError(t, c.Mail("sender@remote.test", nil))
	require.NoError(t, c.Rcpt("sales@example.com", nil))
	require.NoError(t, c.Rcpt("support@example.com", nil))
	w, err := c.Data()
	require.NoError(t, err)
	_, err = io.WriteString(w, raw)
	require.NoError(t, err)
	require.NoError(t, w.Close())

	sends := relay.snapshot()
	require.Len(t, sends, 1, "two aliases in one transaction must produce ONE relay send")
	assert.Equal(t, []string{"team@dest.test"}, sends[0].to,
		"the shared destination must be named once, not twice")

	// Two routes, so forward.receivedHeader omits the "for" clause rather
	// than disclosing one recipient to the other.
	assert.NotContains(t, string(sends[0].raw), " for ")
}

// TestEndToEndAPIThenSMTPThenRelay is the executable proof that the pieces
// the daemon wires together — the management API, the SMTP daemon, and the
// relay — form one working product: an account, a domain and an alias
// created entirely through the HTTP API drive a real SMTP delivery, and
// disabling the alias through the same API immediately stops it, all
// against one real database.
//
// DNS is deliberately not exercised here: TestVerifyDomain_* in
// domain/routing already pin that logic in isolation, so this test marks
// the domain verified with a direct SQL update instead.
func TestEndToEndAPIThenSMTPThenRelay(t *testing.T) {
	if testing.Short() {
		t.Skip("requires docker")
	}

	pool, _ := testpg.Start(t)
	ctx := context.Background()
	log := slog.New(slog.NewTextHandler(io.Discard, nil))

	accounts := account.New(pg.NewAccountRepository(pool), log)
	routes := routing.New(pg.NewRoutingRepository(pool), &net.Resolver{}, log)

	ts := httptest.NewServer(newRouter(Config{RegistrationToken: ""}, api.Services{Accounts: accounts, Routing: routes}, nil, log))
	defer ts.Close()

	// 1-2. Register, getting the account's first API key.
	var reg map[string]any
	apiDo(t, ts, http.MethodPost, "/v1/register", "",
		map[string]any{"email": "owner@example.com"}, http.StatusCreated, &reg)
	apiKey, ok := reg["api_key"].(string)
	require.True(t, ok, "api_key missing from register response: %v", reg)

	// Add the domain.
	var dom map[string]any
	apiDo(t, ts, http.MethodPost, "/v1/domains", apiKey,
		map[string]any{"domain": "example.com"}, http.StatusCreated, &dom)
	domainID, ok := dom["id"].(string)
	require.True(t, ok, "id missing from domain response: %v", dom)

	// 3. Mark it verified directly: the DNS verification path itself is
	// pinned by domain/routing's own tests, not this one.
	_, err := pool.Exec(ctx,
		`UPDATE domains SET verification_status='verified' WHERE id=$1`, domainID)
	require.NoError(t, err)

	// 4. Add the alias.
	var addr map[string]any
	apiDo(t, ts, http.MethodPost, "/v1/addresses", apiKey, map[string]any{
		"domain_id": domainID, "local_part": "hello", "destinations": []string{"me@dest.test"},
	}, http.StatusCreated, &addr)
	addressID, ok := addr["id"].(string)
	require.True(t, ok, "id missing from address response: %v", addr)

	// 5. Send over SMTP, using the same pool the API just wrote through.
	relay := &fakeRelay{}
	smtpAddr, _ := startDaemonSMTP(t, pool, relay)

	raw := "From: cfo@corp.example\r\n" +
		"To: hello@example.com\r\n" +
		"Subject: hi\r\n" +
		"\r\n" +
		"body\r\n"
	require.NoError(t, sendMessage(t, smtpAddr, "hello@example.com", raw))

	// 6. Exactly one relay transaction, byte-identical, with our Received:
	// line as the only thing prepended.
	sends := relay.snapshot()
	require.Len(t, sends, 1, "one inbound message must produce exactly one relay transaction")
	assert.Equal(t, "bounces@mail.test", sends[0].from)
	assert.Equal(t, []string{"me@dest.test"}, sends[0].to)

	relayed := string(sends[0].raw)
	require.True(t, strings.HasSuffix(relayed, raw),
		"the original message must be relayed byte for byte; got %q", relayed)
	prefix := relayed[:len(relayed)-len(raw)]
	assert.True(t, strings.HasPrefix(prefix, "Received: from client.test"),
		"the only prepended field must be our Received: trace line; got %q", prefix)

	// 7. Disable the alias through the API, then resend: RCPT must now be
	// refused outright, before any DATA crosses the wire.
	apiDo(t, ts, http.MethodPut, "/v1/addresses/"+addressID, apiKey, map[string]any{
		"destinations": []string{"me@dest.test"}, "enabled": false,
	}, http.StatusOK, nil)

	c, err := smtp.Dial(smtpAddr)
	require.NoError(t, err)
	defer func() { _ = c.Close() }()
	require.NoError(t, c.Hello("client.test"))
	require.NoError(t, c.Mail("cfo@corp.example", nil))
	rcptErr := c.Rcpt("hello@example.com", nil)
	require.Error(t, rcptErr, "a disabled alias must be refused at RCPT TO")
	assertSMTPCode(t, rcptErr, 550, "hello@example.com")

	assert.Len(t, relay.snapshot(), 1, "the resend to a disabled alias must not produce a second relay transaction")
}

// TestEndToEndBounceMailboxIsRefusedAtRCPT is the executable half of
// TestResolve_BounceAddressIsNeverDeliverable (domain/forward), and the
// loop it exists to close is only reachable through a full wiring: the
// harness's bounce address is mailer-daemon@mail.test, so hosting mail.test
// with a catch-all — which nothing forbids — would make the bounce address
// itself a deliverable mailbox. A bounce arriving there would be forwarded
// onward and leave again with that same address as its sender, feeding
// itself for MaxReceived real deliveries before the Received: loop guard
// noticed.
//
// The catch-all is the point of the fixture: without the guard it would match
// this local part like any other.
func TestEndToEndBounceMailboxIsRefusedAtRCPT(t *testing.T) {
	if testing.Short() {
		t.Skip("requires docker")
	}

	pool, _ := testpg.Start(t)

	domainID := seedDomain(t, pool, "mail.test")
	seedCatchAll(t, pool, domainID)

	relay := &fakeRelay{}
	addr, _ := startDaemonSMTP(t, pool, relay)

	c, err := smtp.Dial(addr)
	require.NoError(t, err)
	defer func() { _ = c.Close() }()

	require.NoError(t, c.Hello("client.test"))
	require.NoError(t, c.Mail("", nil)) // a bounce: null reverse-path

	rcptErr := c.Rcpt("bounces@mail.test", nil)
	require.Error(t, rcptErr, "the bounce mailbox must never be deliverable, catch-all or not")
	assertSMTPCode(t, rcptErr, 550, "bounces@mail.test")

	// Every other local part on the same domain still lands on the catch-all,
	// so this is a targeted refusal and not a broken domain.
	require.NoError(t, c.Rcpt("anyone-else@mail.test", nil))

	assert.Empty(t, relay.snapshot(), "nothing is relayed by a refused RCPT")
}

// TestEndToEndNullReversePathSurvivesToTheRelay pins the exception to the
// envelope sender rewrite end to end: a message that arrived with MAIL
// FROM:<> leaves with MAIL FROM:<> too, rather than picking up our bounce
// address and inviting the destination to bounce a bounce (RFC 5321
// §4.5.5).
func TestEndToEndNullReversePathSurvivesToTheRelay(t *testing.T) {
	if testing.Short() {
		t.Skip("requires docker")
	}

	pool, _ := testpg.Start(t)

	domainID := seedDomain(t, pool, "example.com")
	seedAlias(t, pool, domainID, "hello", "me@dest.test")

	relay := &fakeRelay{}
	addr, _ := startDaemonSMTP(t, pool, relay)

	raw := "Subject: delivery status notification\r\n\r\nyour message bounced\r\n"

	c, err := smtp.Dial(addr)
	require.NoError(t, err)
	require.NoError(t, c.Hello("client.test"))
	require.NoError(t, c.Mail("", nil))
	require.NoError(t, c.Rcpt("hello@example.com", nil))
	w, err := c.Data()
	require.NoError(t, err)
	_, err = io.WriteString(w, raw)
	require.NoError(t, err)
	require.NoError(t, w.Close())
	require.NoError(t, c.Quit())

	sends := relay.snapshot()
	require.Len(t, sends, 1)
	assert.Equal(t, "", sends[0].from,
		"a null reverse-path must reach the relay null, not rewritten to the bounce address")
	assert.True(t, strings.HasSuffix(string(sends[0].raw), raw))
}
