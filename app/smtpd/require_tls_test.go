package smtpd

import (
	"bytes"
	"context"
	"crypto/tls"
	"io"
	"log/slog"
	"os"
	"testing"
	"time"

	"github.com/emersion/go-smtp"
	"github.com/mailvault/mailvault/domain/forward"
	"github.com/mailvault/mailvault/internal/testcert"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestServerAdvertisesStartTLSOnlyWhenConfigured(t *testing.T) {
	fake := &fakeDeliverer{known: map[string]forward.Route{}}

	off := testConfig()
	off.TLSMode = TLSOff
	offAddr := startServer(t, off, fake)

	c, err := smtp.Dial(offAddr)
	require.NoError(t, err)
	require.NoError(t, c.Hello("client.test"))
	ok, _ := c.Extension("STARTTLS")
	assert.False(t, ok, "TLSOff must not advertise a capability the server cannot honour")
	_ = c.Close()

	certPath, keyPath := testcert.Write(t, t.TempDir(), 1, "mail.test")
	on := testConfig()
	on.TLSMode = TLSStartTLS
	on.TLSCert, on.TLSKey = certPath, keyPath
	onAddr := startServer(t, on, fake)

	c2, err := smtp.Dial(onAddr)
	require.NoError(t, err)
	defer func() { _ = c2.Close() }()
	require.NoError(t, c2.Hello("client.test"))
	ok, _ = c2.Extension("STARTTLS")
	assert.True(t, ok)
}

func TestServeThroughImplicitTLSDoesNotAdvertiseStartTLS(t *testing.T) {
	// Regression test for a bug introduced and reverted while building the
	// bounded-shutdown fix above: wrapping every accepted connection (to track
	// it for a forced close) hid the concrete *tls.Conn that Listen produces
	// for TLSImplicit from go-smtp's own "already encrypted" type assertion,
	// which is what suppresses the STARTTLS advertisement. tls_test.go's
	// TestListenWrapsTheSocketOnlyForImplicitTLS never caught it because it
	// drives its own Accept loop and never goes through Server.Serve — this
	// test does, dialing with real TLS against the real serving path.
	certPath, keyPath := testcert.Write(t, t.TempDir(), 1, "mail.test")
	cfg := testConfig()
	cfg.Addr = "127.0.0.1:0"
	cfg.TLSMode = TLSImplicit
	cfg.TLSCert, cfg.TLSKey = certPath, keyPath

	srv, err := New(cfg, &fakeDeliverer{known: map[string]forward.Route{}},
		slog.New(slog.NewTextHandler(io.Discard, nil)))
	require.NoError(t, err)

	ln, err := Listen(cfg)
	require.NoError(t, err)

	done := make(chan error, 1)
	go func() { done <- srv.Serve(ln) }()
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(ctx)
		assert.NoError(t, <-done, "Serve should return nil after Shutdown")
	})

	c, err := smtp.DialTLS(ln.Addr().String(), &tls.Config{InsecureSkipVerify: true}) //nolint:gosec // test
	require.NoError(t, err, "implicit mode must complete a TLS handshake at the socket level")
	defer func() { _ = c.Close() }()

	require.NoError(t, c.Hello("client.test"))

	ok, _ := c.Extension("STARTTLS")
	assert.False(t, ok, "a connection already encrypted end to end must not advertise STARTTLS")
}

func TestNewRejectsAnInvalidTLSConfiguration(t *testing.T) {
	cfg := testConfig()
	cfg.TLSMode = TLSStartTLS // no cert paths

	_, err := New(cfg, &fakeDeliverer{}, slog.New(slog.NewTextHandler(io.Discard, nil)))

	assert.Error(t, err, "the server must refuse to start rather than serve plaintext")
}

func TestNewWiresItsLoggerIntoTheStartTLSCertReloader(t *testing.T) {
	// Regression test: New used to call buildTLSConfig(cfg) before setting
	// cfg.Logger = log, so the certReloader backing STARTTLS's
	// srv.TLSConfig.GetCertificate was built with a nil logger and fell back
	// to buildTLSConfig's own slog.Default() — never configured by the
	// daemon — so a reload or stat failure would log as unstructured text on
	// stderr instead of reaching wherever the caller of New actually sends
	// its logs. Implicit mode was never affected: Server.Listen calls the
	// package-level Listen(s.cfg) after cfg.Logger is set, building its own,
	// correctly-logged certReloader.
	certPath, keyPath := testcert.Write(t, t.TempDir(), 1, "mail.test")

	var logBuf bytes.Buffer
	log := slog.New(slog.NewTextHandler(&logBuf, nil))

	cfg := testConfig()
	cfg.TLSMode = TLSStartTLS
	cfg.TLSCert, cfg.TLSKey = certPath, keyPath

	s, err := New(cfg, &fakeDeliverer{}, log)
	require.NoError(t, err)
	require.NotNil(t, s.srv.TLSConfig)
	require.NotNil(t, s.srv.TLSConfig.GetCertificate)

	// Break the pair and call the exact GetCertificate New wired into
	// go-smtp's TLSConfig — not a certReloader the test built directly the
	// way tls_test.go's reloader tests do — so this exercises New's own
	// wiring, not certReloader's logic in isolation.
	require.NoError(t, os.WriteFile(certPath, []byte("not a certificate"), 0o600))
	bumpMTime(t, certPath)

	cert, err := s.srv.TLSConfig.GetCertificate(nil)
	require.NoError(t, err)
	require.NotNil(t, cert.Leaf)
	assert.Equal(t, int64(1), cert.Leaf.SerialNumber.Int64(), "a broken rewrite must not replace the served certificate")

	assert.Contains(t, logBuf.String(), "level=ERROR",
		"a reload failure through New's STARTTLS config must log via the logger passed to New, not buildTLSConfig's slog.Default() fallback")
}

func TestRequireTLS_PlaintextMailFromIs530(t *testing.T) {
	// Built directly, like TestRejectedRcptIsNotLogged above, rather than
	// through startTLSServer: this test needs its own logger — at Debug
	// level, since that is the level the refusal logs at — to inspect
	// afterwards, and startServer hardcodes a discard logger into New (see
	// New's own doc comment on why cfg.Logger is always overwritten by its
	// log parameter).
	fake := &fakeDeliverer{known: map[string]forward.Route{}}
	certPath, keyPath := testcert.Write(t, t.TempDir(), 1, "mail.test")

	var logs syncLogBuffer
	cfg := testConfig()
	cfg.Addr = "127.0.0.1:0"
	cfg.TLSMode = TLSStartTLS
	cfg.TLSCert, cfg.TLSKey = certPath, keyPath
	cfg.RequireTLS = true

	log := slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
	srv, err := New(cfg, fake, log)
	require.NoError(t, err)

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

	c, err := smtp.Dial(ln.Addr().String())
	require.NoError(t, err)
	defer func() { _ = c.Close() }()
	require.NoError(t, c.Hello("client.test"))

	const sender = "a@b.test"
	err = c.Mail(sender, nil)

	require.Error(t, err)
	var smtpErr *smtp.SMTPError
	require.ErrorAs(t, err, &smtpErr)
	assert.Equal(t, 530, smtpErr.Code)
	assert.Equal(t, smtp.EnhancedCode{5, 7, 0}, smtpErr.EnhancedCode)
	assert.Equal(t, "Must issue a STARTTLS command first", smtpErr.Message)

	_, _, resolves := fake.snapshot()
	assert.Empty(t, resolves, "a plaintext MAIL FROM refused for TLS must never reach Resolve")

	logText := logs.String()
	require.Contains(t, logText, "plaintext_refused",
		"the refusal must still be logged at Debug, or the scan below proves nothing")
	assert.NotContains(t, logText, sender, "the sender address must never reach the log")
}

func TestRequireTLS_AfterStartTLSTheSameClientIsAccepted(t *testing.T) {
	// go-smtp's handleStartTLS (conn.go) closes the pre-upgrade session, sets
	// it to nil, and clears helo, so the client's automatic re-EHLO after the
	// handshake (smtp.Client's startTLS resets didHello) drives a fresh
	// Backend.NewSession on the now-encrypted connection — that is what lets
	// tlsActive flip to true for the very same TCP connection.
	fake := &fakeDeliverer{known: map[string]forward.Route{
		"a@b.test": {AddressID: "a1", Destinations: []string{"x@dest.test"}},
	}}

	cfg := testConfig()
	cfg.TLSMode = TLSStartTLS
	cfg.RequireTLS = true
	addr := startTLSServer(t, cfg, fake)

	// This go-smtp version exposes no separate Dial+Hello+StartTLS steps —
	// its startTLS is unexported. DialStartTLS composes exactly that
	// sequence itself: dial plaintext, EHLO, STARTTLS, handshake — and then
	// the automatic re-EHLO happens on the first command that needs one
	// (Mail, below), which is the mechanism this whole test pins.
	c, err := smtp.DialStartTLS(addr, &tls.Config{InsecureSkipVerify: true}) //nolint:gosec // test
	require.NoError(t, err)
	defer func() { _ = c.Close() }()

	require.NoError(t, c.Mail("a@b.test", nil))
	require.NoError(t, c.Rcpt("a@b.test", nil))

	w, err := c.Data()
	require.NoError(t, err)
	_, err = io.WriteString(w, "Subject: hi\r\n\r\nbody\r\n")
	require.NoError(t, err)
	require.NoError(t, w.Close())

	delivered, _, _ := fake.snapshot()
	assert.Len(t, delivered, 1, "the post-upgrade session must actually deliver, not merely accept MAIL FROM")
}

func TestRequireTLS_ImplicitTLSSatisfiesTheRequirement(t *testing.T) {
	fake := &fakeDeliverer{known: map[string]forward.Route{}}

	cfg := testConfig()
	cfg.TLSMode = TLSImplicit
	cfg.RequireTLS = true
	addr := startTLSServer(t, cfg, fake)

	c, err := smtp.DialTLS(addr, &tls.Config{InsecureSkipVerify: true}) //nolint:gosec // test
	require.NoError(t, err, "implicit mode must complete a TLS handshake at the socket level")
	defer func() { _ = c.Close() }()

	require.NoError(t, c.Hello("client.test"))
	assert.NoError(t, c.Mail("a@b.test", nil))
}

func TestRequireTLS_OffAcceptsPlaintext(t *testing.T) {
	fake := &fakeDeliverer{known: map[string]forward.Route{}}

	cfg := testConfig()
	cfg.TLSMode = TLSStartTLS
	cfg.RequireTLS = false
	addr := startTLSServer(t, cfg, fake)

	c, err := smtp.Dial(addr)
	require.NoError(t, err)
	defer func() { _ = c.Close() }()

	require.NoError(t, c.Hello("client.test"))
	assert.NoError(t, c.Mail("a@b.test", nil))
}

func TestRequireTLS_WithTLSOffIsAConstructionError(t *testing.T) {
	cfg := testConfig()
	cfg.TLSMode = TLSOff
	cfg.RequireTLS = true

	_, err := New(cfg, &fakeDeliverer{}, slog.New(slog.NewTextHandler(io.Discard, nil)))

	require.Error(t, err, "you cannot require what you do not offer")
	assert.Contains(t, err.Error(), "RequireTLS")
}

func TestRequireTLS_PlaintextEHLONoopQuitStillWork(t *testing.T) {
	// RFC 3207 §4: a client must be able to reach STARTTLS at all, so the
	// commands that get it there cannot themselves require TLS first.
	// go-smtp dispatches EHLO/NOOP/QUIT without ever calling into Session, so
	// this pins the property rather than exercising new code (STARTTLS
	// itself is exercised by TestRequireTLS_AfterStartTLSTheSameClientIsAccepted
	// above).
	fake := &fakeDeliverer{known: map[string]forward.Route{}}

	cfg := testConfig()
	cfg.TLSMode = TLSStartTLS
	cfg.RequireTLS = true
	addr := startTLSServer(t, cfg, fake)

	c, err := smtp.Dial(addr)
	require.NoError(t, err)
	defer func() { _ = c.Close() }()

	require.NoError(t, c.Hello("client.test"))
	assert.NoError(t, c.Noop())
	assert.NoError(t, c.Quit())
}

func TestRequireTLS_RepeatedPlaintextMailFromIsAlways530(t *testing.T) {
	// 25 deliberately exceeds maxFailedRecipients (20). That budget lives in
	// Rcpt and only counts failed RCPT TOs — a refusal in Mail never touches
	// it — so this pins that a plaintext MAIL FROM never degrades to 421 no
	// matter how many times it is retried on one connection. failedRcpts
	// cannot demonstrate that: Mail's 530 path never increments it.
	fake := &fakeDeliverer{known: map[string]forward.Route{}}

	cfg := testConfig()
	cfg.TLSMode = TLSStartTLS
	cfg.RequireTLS = true
	addr := startTLSServer(t, cfg, fake)

	c, err := smtp.Dial(addr)
	require.NoError(t, err)
	defer func() { _ = c.Close() }()

	require.NoError(t, c.Hello("client.test"))

	for i := range 25 {
		err := c.Mail("a@b.test", nil)
		require.Error(t, err, "attempt %d", i+1)

		var smtpErr *smtp.SMTPError
		require.ErrorAs(t, err, &smtpErr, "attempt %d", i+1)
		assert.Equal(t, 530, smtpErr.Code, "attempt %d", i+1)
	}

	assert.NoError(t, c.Noop(), "the connection must survive 25 refused MAIL FROM attempts")
}
