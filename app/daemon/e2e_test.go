package daemon

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"filippo.io/age"
	"github.com/emersion/go-smtp"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/mailvault/mailvault/app/api"
	"github.com/mailvault/mailvault/app/smtpd"
	"github.com/mailvault/mailvault/domain/account"
	"github.com/mailvault/mailvault/domain/endpoint"
	"github.com/mailvault/mailvault/domain/forward"
	"github.com/mailvault/mailvault/domain/routing"
	"github.com/mailvault/mailvault/domain/verify"
	"github.com/mailvault/mailvault/gateways/repository/pg"
	resolverapi "github.com/mailvault/mailvault/gateways/resolver/api"
	"github.com/mailvault/mailvault/internal/testcert"
	"github.com/mailvault/mailvault/internal/testpg"
	"github.com/mailvault/mailvault/internal/websign"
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
// proof of spec §6.4: quarantine means forwarded and tagged, never dropped.
// If the cutover had wired ActionQuarantine to skip delivery (the mistake the
// brief calls out as most likely), the relay would have seen nothing.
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
	// the rejection line carries the score and nothing else (property 7's
	// discipline, applied to what we write down rather than what we reply).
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

	// Fixed reply text, cause in the log (property 7's discipline applied to
	// the relay): the reply must not echo the relay's own message back at a
	// sender we have not authenticated.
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
// Task 10 wires together — the management API, the SMTP daemon, and the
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

// TestEndToEndBounceMailboxIsRefusedAtRCPT is the executable half of §6.2
// property 10, and the loop it exists to close is only reachable through a
// full wiring: the harness's bounce address is mailer-daemon@mail.test, so
// hosting mail.test with a catch-all — which nothing forbids — would make the
// bounce address itself a deliverable mailbox. A bounce arriving there would
// be forwarded onward and leave again with that same address as its sender,
// feeding itself for MaxReceived real deliveries before the Received: loop
// guard noticed.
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

// TestEndToEndNullReversePathSurvivesToTheRelay pins §6.2 property 4's
// exception end to end: a message that arrived with MAIL FROM:<> leaves with
// MAIL FROM:<> too, rather than picking up our bounce address and inviting
// the destination to bounce a bounce (RFC 5321 §4.5.5).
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

// TestEndToEndSplitRoles is the executable proof that the deploy-split
// architecture actually works: an api-role process that owns the database
// and answers a token-protected internal resolve endpoint, and a wholly
// separate smtp-role process that never touches a database at all — it
// resolves every recipient by calling the api role over HTTP — still
// deliver mail together exactly as the single "all" role does in every test
// above. It also pins the two properties that make exposing the smtp role
// to the internet with no database credentials safe: plaintext mail is
// refused outright (RequireTLS), and an unreachable api role defers mail
// with 451 rather than bouncing it with a 5xx.
//
// DNS is deliberately not exercised here, matching
// TestEndToEndAPIThenSMTPThenRelay: the domain is marked verified with a
// direct SQL update instead of the real verification path.
func TestEndToEndSplitRoles(t *testing.T) {
	if testing.Short() {
		t.Skip("requires docker")
	}

	ctx := context.Background()

	// --- 1. api role: real Postgres, InternalToken set so
	// /internal/v1/resolve mounts (see api.NewRouter's doc comment), served
	// over HTTP. Its own logger is captured into apiLogs. ---

	pool, _ := testpg.Start(t)

	apiLogs := &syncBuffer{}
	apiLog := slog.New(slog.NewTextHandler(apiLogs, nil))

	accounts := account.New(pg.NewAccountRepository(pool), apiLog)
	routes := routing.New(pg.NewRoutingRepository(pool), &net.Resolver{}, apiLog)

	ts := httptest.NewServer(newRouter(
		Config{RegistrationToken: "", InternalToken: testInternalToken},
		api.Services{
			Accounts:       accounts,
			Routing:        routes,
			Resolver:       pg.NewForwardRepository(pool),
			EndpointHealth: pg.NewEndpointRepository(pool),
		}, nil, apiLog,
	))
	defer ts.Close()

	// --- 2. smtp role, built by hand with no database anywhere on this
	// side: no pool, no pg repository, only an HTTP resolver pointed at ts.
	// That absence is the whole point of the split. Its own logger is
	// captured into a second buffer, smtpLogs. ---

	smtpLogs := &syncBuffer{}
	smtpLog := slog.New(slog.NewTextHandler(smtpLogs, nil))

	resolver, err := resolverapi.New(resolverapi.Config{
		BaseURL: ts.URL,
		Token:   testInternalToken,
		Timeout: 2 * time.Second,
	}, smtpLog)
	require.NoError(t, err)

	const bounceAddress = "bounces@mail.test"
	relay := &fakeRelay{}
	uc := forward.New(resolver, relay, nil, nil, forward.Config{
		BounceAddress: bounceAddress,
		Hostname:      "mail.test",
	}, smtpLog)

	certPath, keyPath := testcert.Write(t, t.TempDir(), 1, "mail.test")

	smtpSrv, err := smtpd.New(smtpd.Config{
		Addr:            "127.0.0.1:0",
		Hostname:        "mail.test",
		TLSMode:         smtpd.TLSStartTLS,
		TLSCert:         certPath,
		TLSKey:          keyPath,
		RequireTLS:      true,
		MaxMessageBytes: 1 << 20,
		MaxRecipients:   10,
		ReadTimeout:     10 * time.Second,
		WriteTimeout:    10 * time.Second,
		RatePerMinute:   6000,
		RateBurst:       100,
		OpTimeout:       10 * time.Second,
		DeliverTimeout:  20 * time.Second,
	}, uc, smtpLog)
	require.NoError(t, err)

	ln, err := smtpSrv.Listen()
	require.NoError(t, err)

	done := make(chan error, 1)
	go func() { done <- smtpSrv.Serve(ln) }()
	t.Cleanup(func() {
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = smtpSrv.Shutdown(shutdownCtx)
		assert.NoError(t, <-done, "Serve should return nil after Shutdown")
	})

	smtpAddr := ln.Addr().String()

	// --- 3. Over the API: register, add the domain, mark it verified with
	// SQL, add the alias. ---

	var reg map[string]any
	apiDo(t, ts, http.MethodPost, "/v1/register", "",
		map[string]any{"email": "owner@example.test"}, http.StatusCreated, &reg)
	apiKey, ok := reg["api_key"].(string)
	require.True(t, ok, "api_key missing from register response: %v", reg)

	var dom map[string]any
	apiDo(t, ts, http.MethodPost, "/v1/domains", apiKey,
		map[string]any{"domain": "example.test"}, http.StatusCreated, &dom)
	domainID, ok := dom["id"].(string)
	require.True(t, ok, "id missing from domain response: %v", dom)

	_, err = pool.Exec(ctx,
		`UPDATE domains SET verification_status='verified' WHERE id=$1`, domainID)
	require.NoError(t, err)

	var addrResp map[string]any
	apiDo(t, ts, http.MethodPost, "/v1/addresses", apiKey, map[string]any{
		"domain_id": domainID, "local_part": "hello", "destinations": []string{"me@dest.test"},
	}, http.StatusCreated, &addrResp)
	_, ok = addrResp["id"].(string)
	require.True(t, ok, "id missing from address response: %v", addrResp)

	// --- 4. Plaintext MAIL FROM must be refused outright: RequireTLS is
	// set, and this connection has not completed STARTTLS. ---

	plainConn, err := smtp.Dial(smtpAddr)
	require.NoError(t, err)
	defer func() { _ = plainConn.Close() }()
	require.NoError(t, plainConn.Hello("client.test"))

	mailErr := plainConn.Mail("cfo@corp.example", nil)
	require.Error(t, mailErr, "MAIL FROM over plaintext must be refused when RequireTLS is set")

	var plaintextErr *smtp.SMTPError
	require.ErrorAs(t, mailErr, &plaintextErr)
	assert.Equal(t, 530, plaintextErr.Code)
	assert.Equal(t, smtp.EnhancedCode{5, 7, 0}, plaintextErr.EnhancedCode)

	assert.Empty(t, relay.snapshot(), "a refused plaintext MAIL FROM must relay nothing")

	// --- 5. Upgrade with STARTTLS, then a full transaction whose recipient
	// the smtp role only knows about because it just asked the api role
	// over HTTP. ---

	raw := "From: cfo@corp.example\r\n" +
		"To: hello@example.test\r\n" +
		"Subject: split-role-relay-proof\r\n" +
		"\r\n" +
		"resolved over http, relayed byte for byte\r\n"

	// go-smtp v0.25 exposes no separate Dial+Hello+StartTLS steps of its
	// own — startTLS is unexported — so DialStartTLS is the only way to
	// drive dial, EHLO, STARTTLS, and the handshake together.
	tlsConn, err := smtp.DialStartTLS(smtpAddr, &tls.Config{InsecureSkipVerify: true}) //nolint:gosec // dialing our own self-signed test certificate from internal/testcert, not a real host
	require.NoError(t, err)
	defer func() { _ = tlsConn.Close() }()

	require.NoError(t, tlsConn.Mail("cfo@corp.example", nil))
	require.NoError(t, tlsConn.Rcpt("hello@example.test", nil))

	w, err := tlsConn.Data()
	require.NoError(t, err)
	_, err = io.WriteString(w, raw)
	require.NoError(t, err)
	require.NoError(t, w.Close())
	require.NoError(t, tlsConn.Quit())

	sends := relay.snapshot()
	require.Len(t, sends, 1, "one delivered message must produce exactly one relay transaction")
	assert.Equal(t, []string{"me@dest.test"}, sends[0].to)
	assert.Equal(t, bounceAddress, sends[0].from,
		"forwarded mail leaves with the configured bounce address, not the original sender")

	relayed := string(sends[0].raw)
	require.True(t, strings.HasSuffix(relayed, raw),
		"the relayed bytes must end with the original message exactly; got %q", relayed)

	// --- 6. Log hygiene on both roles. Distinctive strings throughout, and
	// both buffers proven non-empty above, so neither negative assertion
	// below can pass vacuously. ---

	apiLogText := apiLogs.String()
	smtpLogText := smtpLogs.String()
	require.NotEmpty(t, apiLogText,
		"the api log buffer must have captured something, or the scan below proves nothing")
	require.NotEmpty(t, smtpLogText,
		"the smtp log buffer must have captured something, or the scan below proves nothing")

	for _, secret := range []string{
		"hello@example.test", "cfo@corp.example", "me@dest.test",
		"split-role-relay-proof", "resolved over http, relayed byte for byte",
		testInternalToken,
	} {
		assert.NotContains(t, apiLogText, secret, "the api log output must not contain %q", secret)
		assert.NotContains(t, smtpLogText, secret, "the smtp log output must not contain %q", secret)
	}

	// --- 7. Once the api role is unreachable, the resolver's ErrUnavailable
	// must defer mail (451), never bounce it (5xx): the recipient might
	// still be perfectly good, only unreachable to check right now. ---

	ts.Close()

	outageConn, err := smtp.DialStartTLS(smtpAddr, &tls.Config{InsecureSkipVerify: true}) //nolint:gosec // dialing our own self-signed test certificate from internal/testcert, not a real host
	require.NoError(t, err)
	defer func() { _ = outageConn.Close() }()

	require.NoError(t, outageConn.Mail("cfo@corp.example", nil))
	rcptErr := outageConn.Rcpt("hello@example.test", nil)
	require.Error(t, rcptErr, "RCPT TO must be refused once the api role is unreachable")

	var outageErr *smtp.SMTPError
	require.ErrorAs(t, rcptErr, &outageErr)
	assert.Equal(t, 451, outageErr.Code,
		"an unreachable resolver must tempfail, never bounce a message that might still be good")

	assert.Len(t, relay.snapshot(), 1, "the outage attempt must not add a second relay transaction")
}

// apiDo issues one JSON request against ts, authenticating with apiKey (a
// bearer token) when non-empty, asserts the response status, and decodes
// the response body into out unless out is nil.
func apiDo(t *testing.T, ts *httptest.Server, method, path, apiKey string, body any, wantStatus int, out any) {
	t.Helper()

	var buf bytes.Buffer
	require.NoError(t, json.NewEncoder(&buf).Encode(body))

	req, err := http.NewRequest(method, ts.URL+path, &buf)
	require.NoError(t, err)
	req.Header.Set("Content-Type", "application/json")
	if apiKey != "" {
		req.Header.Set("Authorization", "Bearer "+apiKey)
	}

	resp, err := ts.Client().Do(req)
	require.NoError(t, err)
	defer func() { _ = resp.Body.Close() }()

	respBody, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	require.Equal(t, wantStatus, resp.StatusCode, "%s %s: response body: %s", method, path, respBody)

	if out != nil {
		require.NoError(t, json.Unmarshal(respBody, out))
	}
}

// --- fixtures ---------------------------------------------------------

// seedDomain inserts an owner and a verified domain, returning the domain's
// id. verification_token is NOT NULL with no default, so it is supplied
// here even though nothing in the forwarding path reads it.
func seedDomain(t *testing.T, pool *pgxpool.Pool, domain string) string {
	t.Helper()
	ctx := context.Background()

	var userID, domainID string
	require.NoError(t, pool.QueryRow(ctx,
		`INSERT INTO users (email) VALUES ($1) RETURNING id`, "owner@"+domain,
	).Scan(&userID))
	require.NoError(t, pool.QueryRow(ctx,
		`INSERT INTO domains (user_id, domain, verification_status, verification_token)
		 VALUES ($1, $2, 'verified', $3) RETURNING id`, userID, domain, "tok-"+domain,
	).Scan(&domainID))
	return domainID
}

// seedAlias inserts an enabled alias for one local part.
func seedAlias(t *testing.T, pool *pgxpool.Pool, domainID, localPart string, dests ...string) {
	t.Helper()
	_, err := pool.Exec(context.Background(),
		`INSERT INTO addresses (domain_id, local_part, destinations) VALUES ($1, $2, $3)`,
		domainID, localPart, dests)
	require.NoError(t, err)
}

// seedCatchAll inserts the domain's catch-all: an addresses row whose
// local_part is NULL. A catch-all takes no destinations, and an address with
// no sink is deferred at RCPT TO, so it gets an inbox — enough for tests that
// only look at RCPT TO.
func seedCatchAll(t *testing.T, pool *pgxpool.Pool, domainID string) {
	t.Helper()
	_, err := pool.Exec(context.Background(),
		`WITH box AS (
			INSERT INTO inboxes (user_id, name, age_recipient)
			SELECT user_id, 'main', $2 FROM domains WHERE id = $1
			RETURNING id
		)
		INSERT INTO addresses (domain_id, local_part, destinations, inbox_id)
		SELECT $1, NULL, '{}', id FROM box`,
		domainID, "age1ql3z7hjy54pw3hyww5ayyfg7zqgvc7w3j2elw8zmrj2kg5sfn9aqmcac8p")
	require.NoError(t, err)
}

// --- fakes ------------------------------------------------------------

// relayedMessage is one recorded Relay.Send call.
type relayedMessage struct {
	from string
	to   []string
	raw  []byte
}

// fakeRelay is an in-process forward.Relay. It records every send and can be
// given a per-destination outcome function, which is how the permanent- and
// temporary-failure paths are driven without a second SMTP server.
type fakeRelay struct {
	mu    sync.Mutex
	sends []relayedMessage

	// outcomes, when set, produces the per-destination results for a send.
	// Nil means every destination succeeds.
	outcomes func(to []string) []forward.Outcome
}

var _ forward.Relay = (*fakeRelay)(nil)

func (f *fakeRelay) Send(_ context.Context, from string, to []string, raw []byte) ([]forward.Outcome, error) {
	f.mu.Lock()
	defer f.mu.Unlock()

	f.sends = append(f.sends, relayedMessage{
		from: from,
		to:   append([]string(nil), to...),
		raw:  append([]byte(nil), raw...),
	})

	if f.outcomes != nil {
		return f.outcomes(to), nil
	}

	out := make([]forward.Outcome, len(to))
	for i, d := range to {
		out[i] = forward.Outcome{Destination: d}
	}
	return out, nil
}

func (f *fakeRelay) snapshot() []relayedMessage {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]relayedMessage(nil), f.sends...)
}

// fakeVerifyResolver is a minimal verify.Resolver for the end-to-end tests:
// every query fails NXDOMAIN except the DNSBL domain-zone names a test
// deliberately provisions as "listed" via ipAddr.
type fakeVerifyResolver struct {
	ipAddr map[string][]net.IPAddr
	// txt serves SPF and DMARC TXT record lookups. Keyed exactly as those
	// checks query: the bare domain for SPF (spf.go passes it straight to
	// blitiri.com.ar/go/spf, which issues no trailing dot), and
	// "_dmarc.<domain>" for DMARC (go-msgauth/dmarc's LookupWithOptions
	// prepends that prefix itself before calling our LookupTXT bridge).
	txt map[string][]string
}

func (f *fakeVerifyResolver) LookupTXT(_ context.Context, name string) ([]string, error) {
	if recs, ok := f.txt[name]; ok {
		return recs, nil
	}
	return nil, notFoundDNSErr(name)
}

func (f *fakeVerifyResolver) LookupMX(_ context.Context, name string) ([]*net.MX, error) {
	return nil, notFoundDNSErr(name)
}

func (f *fakeVerifyResolver) LookupIPAddr(_ context.Context, host string) ([]net.IPAddr, error) {
	if recs, ok := f.ipAddr[host]; ok {
		return recs, nil
	}
	return nil, notFoundDNSErr(host)
}

func (f *fakeVerifyResolver) LookupAddr(_ context.Context, addr string) ([]string, error) {
	return nil, notFoundDNSErr(addr)
}

func notFoundDNSErr(name string) error {
	return &net.DNSError{Err: "no such host", Name: name, IsNotFound: true}
}

var _ verify.Resolver = (*fakeVerifyResolver)(nil)

// --- harness ----------------------------------------------------------

// startDaemonSMTP runs the real wiring — pg repository, forward use case,
// smtpd server — against the given relay on a loopback port, and returns its
// address plus the captured log output. Every test using this gets the log
// capture, even the ones that don't inspect it, because it costs nothing and
// keeps the helper single-purpose.
//
// The Verifier is nil, which is deliberate: it is what lets
// TestEndToEndForwardsByteIdentical assert that the ONLY field prepended to
// a forwarded message is the Received: line. Tests that want the anti-spam
// pipeline itself use startDaemonSMTPWithVerifier below.
func startDaemonSMTP(t *testing.T, pool *pgxpool.Pool, relay forward.Relay) (addr string, logs *syncBuffer) {
	t.Helper()
	return startDaemonSMTPWithVerifier(t, pool, relay, nil)
}

// startDaemonSMTPWithVerifier is startDaemonSMTP plus an explicit Verifier,
// for the end-to-end tests that exercise the anti-spam wiring itself against
// a real database.
func startDaemonSMTPWithVerifier(t *testing.T, pool *pgxpool.Pool, relay forward.Relay, v smtpd.Verifier) (addr string, logs *syncBuffer) {
	t.Helper()

	logs = &syncBuffer{}
	log := slog.New(slog.NewTextHandler(logs, nil))
	uc := forward.New(pg.NewForwardRepository(pool), relay, nil, nil, forward.Config{
		BounceAddress: "bounces@mail.test",
		Hostname:      "mail.test",
	}, log)

	srv, err := smtpd.New(smtpd.Config{
		Addr:            "127.0.0.1:0",
		Hostname:        "mail.test",
		TLSMode:         smtpd.TLSOff,
		MaxMessageBytes: 1 << 20,
		MaxRecipients:   10,
		ReadTimeout:     10 * time.Second,
		WriteTimeout:    10 * time.Second,
		RatePerMinute:   6000,
		RateBurst:       100,
		OpTimeout:       10 * time.Second,
		DeliverTimeout:  20 * time.Second,
		Verifier:        v,
	}, uc, log)
	require.NoError(t, err)

	// srv.Listen(), not a bare net.Listen: this is the "real wiring" helper
	// (see doc comment above), so it must exercise the same accept-time L0
	// path production uses — otherwise RatePerMinute/RateBurst above are dead
	// on this, the one test surface meant to catch exactly that.
	ln, err := srv.Listen()
	require.NoError(t, err)

	done := make(chan error, 1)
	go func() { done <- srv.Serve(ln) }()

	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(ctx)
		assert.NoError(t, <-done, "Serve should return nil after Shutdown")
	})

	return ln.Addr().String(), logs
}

// sendMessage runs one complete transaction and returns the DATA result.
func sendMessage(t *testing.T, addr, to, body string) error {
	t.Helper()

	c, err := smtp.Dial(addr)
	require.NoError(t, err)
	defer func() { _ = c.Close() }()

	require.NoError(t, c.Hello("client.test"))
	require.NoError(t, c.Mail("sender@remote.test", nil))
	require.NoError(t, c.Rcpt(to, nil))

	w, err := c.Data()
	require.NoError(t, err)
	if _, err := io.WriteString(w, body); err != nil {
		return err
	}
	return w.Close()
}

// syncBuffer is a bytes.Buffer safe for concurrent writes: the SMTP server
// logs from its own goroutines while a test reads the buffer after delivery
// completes, and this repo's tests run with -race.
type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// assertSMTPCode checks the numeric reply code the server sent, rather than
// matching on err.Error()'s text: go-smtp's client always returns rejections
// as *smtp.SMTPError, whose Error() renders as "SMTP error 550: ...", not a
// bare "550 ..." — a prefix match against the string would never pass.
func assertSMTPCode(t *testing.T, err error, want int, recipient string) {
	t.Helper()

	var smtpErr *smtp.SMTPError
	if errors.As(err, &smtpErr) {
		assert.Equal(t, want, smtpErr.Code, "recipient %s: reply was %q", recipient, err)
		return
	}
	assert.True(t, strings.HasPrefix(err.Error(), strconv.Itoa(want)),
		"recipient %s: expected a %d reply, got %q", recipient, want, err)
}

// --- Task 14: the wiring, end to end -----------------------------------

// seedAliasWithEndpoint inserts an enabled, endpoint-only alias plus a
// verified endpoint attached to it, and returns the endpoint's id.
//
// Endpoint-only: destinations is empty, which the 000002 migration's relaxed
// bound permits. That is deliberate — it means the relay is never involved,
// so anything that arrives at the endpoint got there through the webhook
// path and nothing else.
func seedAliasWithEndpoint(t *testing.T, pool *pgxpool.Pool, domainID, localPart, url, ageRecipient string) string {
	t.Helper()
	return seedAddressWithEndpoint(t, pool, domainID, &localPart, url, ageRecipient)
}

// seedAddressWithEndpoint is seedAliasWithEndpoint with a nullable local
// part, so it can seed a catch-all too.
func seedAddressWithEndpoint(t *testing.T, pool *pgxpool.Pool, domainID string, localPart *string, url, ageRecipient string) string {
	t.Helper()
	ctx := context.Background()

	var addressID, endpointID, userID string
	require.NoError(t, pool.QueryRow(ctx,
		`INSERT INTO addresses (domain_id, local_part, destinations) VALUES ($1, $2, '{}')
		 RETURNING id`, domainID, localPart,
	).Scan(&addressID))
	require.NoError(t, pool.QueryRow(ctx,
		`SELECT user_id FROM domains WHERE id = $1`, domainID).Scan(&userID))
	require.NoError(t, pool.QueryRow(ctx,
		`INSERT INTO endpoints (user_id, name, url, age_recipient, encrypt, format, state, verify_token, verified_at)
		 VALUES ($1, 'prod', $2, $3, true, 'json', 'verified', 'seeded-token', now())
		 RETURNING id`, userID, url, ageRecipient,
	).Scan(&endpointID))
	_, err := pool.Exec(ctx,
		`INSERT INTO address_endpoints (address_id, endpoint_id) VALUES ($1, $2)`, addressID, endpointID)
	require.NoError(t, err)
	return endpointID
}

// capturedPost is one request an endpoint fixture received.
type capturedPost struct {
	body    []byte
	headers http.Header
}

// endpointServer is an httptest.Server standing in for a customer's
// receiver. It records every POST and answers 200.
func endpointServer(t *testing.T) (*httptest.Server, func() []capturedPost) {
	t.Helper()

	var (
		mu   sync.Mutex
		got  []capturedPost
		srv  *httptest.Server
		hndl = func(w http.ResponseWriter, r *http.Request) {
			body, err := io.ReadAll(r.Body)
			require.NoError(t, err)
			mu.Lock()
			got = append(got, capturedPost{body: body, headers: r.Header.Clone()})
			mu.Unlock()
			w.WriteHeader(http.StatusOK)
		}
	)
	srv = httptest.NewServer(http.HandlerFunc(hndl))
	t.Cleanup(srv.Close)

	return srv, func() []capturedPost {
		mu.Lock()
		defer mu.Unlock()
		return append([]capturedPost(nil), got...)
	}
}

// webhookE2EConfig is migrationConfig plus everything build needs to wire
// endpoint delivery against a loopback httptest server: a signing key, and
// the two development-only relaxations that let an http:// URL on 127.0.0.1
// past the egress screen.
func webhookE2EConfig(dsn string) Config {
	cfg := migrationConfig(dsn)
	cfg.Environment = "development"
	cfg.WebhookSigningKey = testWebhookSeed
	cfg.WebhookSigningKeyID = "e2e"
	cfg.WebhookTimeout = 10 * time.Second
	cfg.WebhookMaxBytes = 26214400
	cfg.WebhookAllowInsecure = true
	cfg.WebhookAllowPrivate = true
	// Set so the all-role daemon mounts /internal/v1/*, which is the only
	// way to see from outside whether build wired the health recorder.
	cfg.InternalToken = testInternalToken
	return cfg
}

// TestEndToEndEncryptedWebhookDelivery is the executable proof that Task 14
// actually connected the thirteen tasks before it. Every part of the webhook
// feature existed and was tested in isolation before this; none of it ran in
// production, and none of the ways it could stay unwired break the build.
//
// So this deliberately goes through build(ctx, cfg) rather than assembling
// the pieces by hand: a real Config, the real construction path, a real
// SMTP transaction over a real socket, resolved out of a real database, and
// a real POST arriving at a real HTTP server. Then it decrypts the body with
// a real age identity and verifies the signature against the key the daemon
// publishes at its own well-known route.
//
// If build stopped wiring the poster, the guard, the signer, the recipient
// validator or the health recorder, this test fails. That is the entire
// point of it.
func TestEndToEndEncryptedWebhookDelivery(t *testing.T) {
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
	endpointID := seedAliasWithEndpoint(t, pool, domainID, "hooks",
		endpointSrv.URL, identity.Recipient().String())

	d, err := build(ctx, webhookE2EConfig(dsn))
	require.NoError(t, err)
	defer d.pool.Close()
	defer func() { _ = d.httpLn.Close() }()

	// The wiring itself, asserted before a single byte moves: each of these
	// is nil in the unwired state and nothing else would notice.
	require.NotNil(t, d.poster, "build must wire a poster, or every endpoint delivery fails permanently")
	require.NotNil(t, d.endpoints, "build must wire the endpoints use case, or /v1/endpoints is unmounted")
	require.Len(t, d.signingKeys, 1, "build must publish the verifying half of the signing key")
	// A key that is not one, on an endpoint otherwise acceptable: refused
	// before anything is stored, and refused by the parser. Built without a
	// validator the use case refuses every key, which reads the same from
	// the status code and differs only in why.
	_, probeErr := d.endpoints.Add(ctx, "wiring-probe", endpoint.Input{
		Name: "wiring-probe", URL: endpointSrv.URL, AgeRecipient: "age1notakey", Encrypt: true,
	})
	require.ErrorIs(t, probeErr, endpoint.ErrInvalidRecipient)
	assert.NotContains(t, probeErr.Error(), "not wired",
		"build must give the endpoints use case a recipient validator, which fails closed without one")

	done := make(chan error, 1)
	go func() { done <- d.smtpSrv.Serve(d.smtpLn) }()
	t.Cleanup(func() {
		shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer shutdownCancel()
		_ = d.smtpSrv.Shutdown(shutdownCtx)
		assert.NoError(t, <-done, "Serve should return nil after Shutdown")
	})

	const subject = "quarterly-numbers-webhook"
	raw := "From: cfo@corp.example\r\n" +
		"To: hooks@example.test\r\n" +
		"Subject: " + subject + "\r\n" +
		"\r\n" +
		"revenue was 4.2M and the acquisition closes friday\r\n"

	require.NoError(t, sendMessageFrom(t, d.smtpLn.Addr().String(), "cfo@corp.example", "hooks@example.test", raw))

	got := posts()
	require.Len(t, got, 1, "one inbound message must produce exactly one POST")
	post := got[0]

	// 1. It left encrypted. Asserted as "the plaintext is not in there"
	//    first, because that is the claim, and then positively by actually
	//    decrypting it — either check alone is weaker than it looks.
	assert.Equal(t, "age", post.headers.Get("X-MailVault-Encryption"))
	assert.NotContains(t, string(post.body), subject,
		"the posted body must not carry the subject in the clear")
	assert.NotContains(t, string(post.body), "acquisition closes friday",
		"the posted body must not carry the message body in the clear")

	r, err := age.Decrypt(bytes.NewReader(post.body), identity)
	require.NoError(t, err, "the posted body must decrypt with the endpoint's own age identity")
	plain, err := io.ReadAll(r)
	require.NoError(t, err)

	var payload struct {
		Recipient string `json:"recipient"`
		Message   struct {
			Subject string `json:"subject"`
		} `json:"message"`
		Auth struct {
			Action string `json:"action"`
			SPF    struct {
				Result string `json:"result"`
			} `json:"spf"`
			DMARC struct {
				Result string `json:"result"`
			} `json:"dmarc"`
		} `json:"authentication"`
	}
	require.NoError(t, json.Unmarshal(plain, &payload))
	assert.Equal(t, "hooks@example.test", payload.Recipient)
	assert.Equal(t, subject, payload.Message.Subject)

	// The documented authentication block is actually filled in. It was
	// permanently empty until the SMTP session started carrying the verify
	// result onto the envelope: only the poster's own unit test ever set
	// that field, so every real delivery shipped
	// "spf":{"result":""} while docs/webhooks.md showed it populated. A
	// receiver gating on dmarc.result would have seen "" forever.
	assert.Equal(t, "accept", payload.Auth.Action,
		"the pipeline's verdict must reach the payload, not the zero value")
	assert.NotEmpty(t, payload.Auth.SPF.Result,
		"every check reports a status, even a disabled one (\"none\") — never an empty string")
	assert.NotEmpty(t, payload.Auth.DMARC.Result)

	// 2. The signature verifies against the key this daemon publishes, with
	//    the id it publishes it under. A receiver that fetched the key from
	//    the well-known route and ran websign.Verify — which is exactly what
	//    docs/webhooks.md tells them to do — gets this result.
	rec := httptest.NewRecorder()
	d.handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/.well-known/mailvault-webhook-keys", nil))
	require.Equal(t, http.StatusOK, rec.Code)

	var keySet struct {
		Keys []struct {
			ID        string `json:"id"`
			Alg       string `json:"alg"`
			PublicKey string `json:"public_key"`
		} `json:"keys"`
	}
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &keySet))
	require.Len(t, keySet.Keys, 1, "the well-known route must publish the signing key, or no receiver can verify")
	assert.Equal(t, "e2e", keySet.Keys[0].ID)
	assert.Equal(t, "ed25519", keySet.Keys[0].Alg)

	sig := post.headers.Get("X-MailVault-Signature")
	require.NotEmpty(t, sig)
	assert.Contains(t, sig, "k=e2e", "the header must name the key id the well-known route publishes")

	// The management surface is mounted too: 401 (no api key) rather than
	// 404 (no such route). A nil endpoints service unmounts /v1/endpoints
	// silently, and nothing else in this daemon would look any different.
	rec = httptest.NewRecorder()
	d.handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/v1/endpoints", nil))
	assert.Equal(t, http.StatusUnauthorized, rec.Code,
		"/v1/endpoints must be mounted; a 404 here means the endpoints use case was not wired into the router")

	// And the internal health-report surface the smtp role calls back on.
	// It is mounted only when build passed a non-nil health recorder, so a
	// 404 here means that wiring was dropped — which would cost a split
	// deployment its endpoint health silently, with delivery still working.
	healthReq := httptest.NewRequest(http.MethodPost, "/internal/v1/endpoint-health",
		strings.NewReader(`{"endpoint_id":"`+endpointID+`","ok":true}`))
	healthReq.Header.Set("Authorization", "Bearer "+testInternalToken)
	healthReq.Header.Set("Content-Type", "application/json")
	rec = httptest.NewRecorder()
	d.handler.ServeHTTP(rec, healthReq)
	assert.Equal(t, http.StatusNoContent, rec.Code,
		"/internal/v1/endpoint-health must be mounted with a live recorder behind it")
	assert.NoError(t, websign.Verify(sig, post.body, keySet.Keys[0].PublicKey, time.Now(), 5*time.Minute))

	// Flip one byte and it must stop verifying, or the check above proves
	// nothing about the signature.
	tampered := append([]byte(nil), post.body...)
	tampered[len(tampered)-1] ^= 0xff
	assert.Error(t, websign.Verify(sig, tampered, keySet.Keys[0].PublicKey, time.Now(), 5*time.Minute))

	// 3. Health was recorded, which is what proves the poster's Recorder was
	//    wired for this role rather than left nil. An all-role daemon writes
	//    it straight to the database it owns.
	var successes int
	require.Eventually(t, func() bool {
		var lastSuccess *time.Time
		if err := pool.QueryRow(ctx,
			`SELECT last_success_at FROM endpoints WHERE id = $1`, endpointID).Scan(&lastSuccess); err != nil {
			return false
		}
		if lastSuccess != nil {
			successes++
		}
		return successes > 0
	}, 5*time.Second, 50*time.Millisecond,
		"a successful delivery must record endpoint health, or the poster's Recorder is not wired")
}

// TestEndToEndSMTPRoleReportsEndpointHealthOverTheInternalAPI is the
// role-specific half of the wiring, and the one that cannot be seen from a
// single-process test: the smtp role holds no database credentials at all,
// so its poster's health Recorder has to be the resolverapi.Client — the
// same client, the same token, the same internal surface it already resolves
// recipients through. Wire the wrong one and delivery still works perfectly;
// health simply stops being recorded, for ever, silently.
func TestEndToEndSMTPRoleReportsEndpointHealthOverTheInternalAPI(t *testing.T) {
	if testing.Short() {
		t.Skip("requires docker")
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	identity, err := age.GenerateX25519Identity()
	require.NoError(t, err)

	endpointSrv, posts := endpointServer(t)

	// --- The api role: a real database behind newRouter, with the internal
	// surface mounted. ---
	pool, _ := testpg.Start(t)
	domainID := seedDomain(t, pool, "example.test")
	endpointID := seedAliasWithEndpoint(t, pool, domainID, "hooks",
		endpointSrv.URL, identity.Recipient().String())

	apiLog := slog.New(slog.NewTextHandler(io.Discard, nil))
	ts := httptest.NewServer(newRouter(
		Config{InternalToken: testInternalToken},
		api.Services{
			Accounts:       account.New(pg.NewAccountRepository(pool), apiLog),
			Routing:        routing.New(pg.NewRoutingRepository(pool), &net.Resolver{}, apiLog),
			Resolver:       pg.NewForwardRepository(pool),
			EndpointHealth: pg.NewEndpointRepository(pool),
		}, nil, apiLog,
	))
	defer ts.Close()

	// --- The smtp role, built by build() with no DATABASE_URL reachable
	// from it: DatabaseURL is left at migrationConfig's value but the role
	// never opens a pool, which is the property under test. ---
	cfg := webhookE2EConfig("postgres://unused@127.0.0.1:1/unused?sslmode=disable")
	cfg.Role = roleSMTP
	cfg.APIURL = ts.URL
	cfg.InternalToken = testInternalToken
	cfg.ResolveTimeout = 2 * time.Second

	d, err := build(ctx, cfg)
	require.NoError(t, err)
	require.Nil(t, d.pool, "the smtp role must open no database pool")
	defer func() { _ = d.httpLn.Close() }()

	require.NotNil(t, d.poster, "the smtp role must wire a poster: it is the role that delivers")
	assert.Nil(t, d.endpoints, "the smtp role owns no database and must wire no endpoints use case")
	assert.IsType(t, (*resolverapi.Client)(nil), d.resolver)

	done := make(chan error, 1)
	go func() { done <- d.smtpSrv.Serve(d.smtpLn) }()
	t.Cleanup(func() {
		shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer shutdownCancel()
		_ = d.smtpSrv.Shutdown(shutdownCtx)
		assert.NoError(t, <-done, "Serve should return nil after Shutdown")
	})

	raw := "From: cfo@corp.example\r\n" +
		"To: hooks@example.test\r\n" +
		"Subject: split-role-webhook\r\n" +
		"\r\n" +
		"posted from a pod with no database credentials\r\n"

	require.NoError(t, sendMessageFrom(t, d.smtpLn.Addr().String(), "cfo@corp.example", "hooks@example.test", raw))

	require.Len(t, posts(), 1, "the smtp role must post to the endpoint it learned about over HTTP")

	require.Eventually(t, func() bool {
		var lastSuccess *time.Time
		if err := pool.QueryRow(ctx,
			`SELECT last_success_at FROM endpoints WHERE id = $1`, endpointID).Scan(&lastSuccess); err != nil {
			return false
		}
		return lastSuccess != nil
	}, 5*time.Second, 50*time.Millisecond,
		"the smtp role must report delivery health back over /internal/v1/endpoint-health")
}

// sendMessageFrom is sendMessage with the envelope sender under the caller's
// control, which the webhook tests need because the payload carries it.
func sendMessageFrom(t *testing.T, addr, from, to, body string) error {
	t.Helper()

	c, err := smtp.Dial(addr)
	require.NoError(t, err)
	defer func() { _ = c.Close() }()

	require.NoError(t, c.Hello("client.test"))
	require.NoError(t, c.Mail(from, nil))
	require.NoError(t, c.Rcpt(to, nil))

	w, err := c.Data()
	require.NoError(t, err)
	if _, err := io.WriteString(w, body); err != nil {
		return err
	}
	if err := w.Close(); err != nil {
		return err
	}
	return c.Quit()
}
