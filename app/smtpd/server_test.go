package smtpd

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/emersion/go-smtp"
	"github.com/mailvault/mailvault/domain/forward"
	"github.com/mailvault/mailvault/domain/verify"
	"github.com/mailvault/mailvault/internal/testcert"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// fakeDeliverer stands in for the forward use case.
type fakeDeliverer struct {
	mu sync.Mutex

	// known maps a recipient address to the route it should resolve to.
	known map[string]forward.Route
	// deliverErr, when set, is returned by every Deliver call.
	deliverErr error
	// deliverHook, when set, runs inside Deliver before anything is
	// recorded. It exists for the timeout tests, which need Deliver to take
	// measurable time so that the state recorded below is observed AFTER
	// that time has passed.
	deliverHook func()

	// ctxHadDeadline and ctxLive describe the context the session handed to
	// the last Deliver call, sampled once deliverHook has returned. They are
	// recorded here, under the fake's own mutex, rather than assigned to a
	// captured local inside the hook: the hook runs on the session's
	// goroutine and the assertions run on the test's, so a captured local
	// would be an unsynchronised cross-goroutine read that happens to work.
	ctxHadDeadline bool
	ctxLive        bool

	resolveCalls []string
	delivered    [][]byte
	// deliveredTo holds one entry per Deliver call: the AddressIDs of every
	// route that call carried. It is [][]string rather than []string
	// precisely because DATA now makes exactly ONE Deliver call for the
	// whole transaction — a flat list could not tell "one call with two
	// routes" from "two calls with one route each", which is the property
	// the multi-recipient tests below exist to pin.
	deliveredTo  [][]string
	deliveredEnv []forward.Envelope
}

func (f *fakeDeliverer) Resolve(_ context.Context, addr string) (forward.Route, error) {
	f.mu.Lock()
	defer f.mu.Unlock()

	f.resolveCalls = append(f.resolveCalls, addr)
	if r, ok := f.known[addr]; ok {
		return r, nil
	}
	return forward.Route{}, forward.ErrRecipientNotFound
}

func (f *fakeDeliverer) Deliver(ctx context.Context, routes []forward.Route, raw []byte, env forward.Envelope) error {
	if f.deliverHook != nil {
		f.deliverHook()
	}

	f.mu.Lock()
	defer f.mu.Unlock()

	// Sampled before the error branch below, so a failing delivery still
	// records what deadline it was given.
	_, f.ctxHadDeadline = ctx.Deadline()
	f.ctxLive = ctx.Err() == nil

	if f.deliverErr != nil {
		return f.deliverErr
	}

	ids := make([]string, len(routes))
	for i, r := range routes {
		ids[i] = r.AddressID
	}
	f.delivered = append(f.delivered, append([]byte(nil), raw...))
	f.deliveredTo = append(f.deliveredTo, ids)
	f.deliveredEnv = append(f.deliveredEnv, env)

	return nil
}

func (f *fakeDeliverer) snapshot() (delivered [][]byte, to [][]string, resolves []string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.delivered, f.deliveredTo, f.resolveCalls
}

// ctxSnapshot reports what the last Deliver call's context looked like once
// deliverHook had run.
func (f *fakeDeliverer) ctxSnapshot() (hadDeadline, live bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.ctxHadDeadline, f.ctxLive
}

// fakeVerifier stands in for the anti-spam pipeline. It returns a fixed
// Result on every call and records every Input it was given, so a test can
// assert both what the session did with the verdict and what it assembled
// for the pipeline to check.
type fakeVerifier struct {
	result verify.Result

	mu     sync.Mutex
	inputs []verify.Input
	calls  int
}

func (f *fakeVerifier) Verify(_ context.Context, in verify.Input) verify.Result {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.inputs = append(f.inputs, in)
	f.calls++
	return f.result
}

func (f *fakeVerifier) snapshot() (inputs []verify.Input, calls int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.inputs, f.calls
}

func testConfig() Config {
	return Config{
		Hostname:        "mail.test",
		TLSMode:         TLSOff,
		MaxMessageBytes: 1 << 20,
		MaxRecipients:   5,
		ReadTimeout:     10 * time.Second,
		WriteTimeout:    10 * time.Second,
		RatePerMinute:   600,
		RateBurst:       50,
		OpTimeout:       5 * time.Second,
		// Discards limitedListener's accept-time refusal logging (Config.Logger)
		// so a test that never goes through New — and so never gets this set
		// automatically — doesn't fall back to slog.Default() and spew to
		// stderr on an ordinary refusal.
		Logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
	}
}

// startServer runs a server on a loopback port and returns its address.
//
// It binds through Listen(cfg) — the same path production uses via
// Server.Listen — rather than a bare net.Listen, so every test built on this
// helper exercises the real accept-time controls (rate limit, concurrency
// caps, connection lifetime) with whatever values cfg sets. A bare
// net.Listen here would leave testConfig()'s RatePerMinute/RateBurst dead on
// every test that uses this helper — exactly the gap that let a future
// Server.Serve(someListener) silently drop them with no compile error and no
// failing test.
func startServer(t *testing.T, cfg Config, d Deliverer) string {
	t.Helper()

	cfg.Addr = "127.0.0.1:0"

	srv, err := New(cfg, d, slog.New(slog.NewTextHandler(io.Discard, nil)))
	require.NoError(t, err)

	// srv.Listen(), not the package-level Listen(cfg): this is the sanctioned
	// pairing (see Server.Listen's doc comment), and using it here means
	// every test built on this helper also covers that method, not just the
	// one protected test that calls the package-level function directly.
	ln, err := srv.Listen()
	require.NoError(t, err)

	done := make(chan error, 1)
	go func() { done <- srv.Serve(ln) }()

	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(ctx)
		select {
		case err := <-done:
			assert.NoError(t, err, "Serve should return nil after Shutdown")
		case <-time.After(5 * time.Second):
			t.Error("Serve did not return within 5s of Shutdown")
		}
	})

	return ln.Addr().String()
}

// startTLSServer wires a throwaway certificate into cfg (TLSCert/TLSKey) and
// starts the server via startServer. The caller sets cfg.TLSMode
// (TLSStartTLS or TLSImplicit) before calling this — both modes need a
// certificate to serve, and generating a fresh one per call keeps every test
// built on this helper independent of the others.
func startTLSServer(t *testing.T, cfg Config, d Deliverer) (addr string) {
	t.Helper()

	certPath, keyPath := testcert.Write(t, t.TempDir(), 1, "mail.test")
	cfg.TLSCert, cfg.TLSKey = certPath, keyPath

	return startServer(t, cfg, d)
}

func TestShutdownReturnsNilRatherThanADeadlineErrorWhenAnIdlePeerHoldsItOpen(t *testing.T) {
	// go-smtp's own Shutdown closes listeners but never the live connections —
	// it only waits on them. A single peer that connects and then does nothing
	// would otherwise pin Shutdown open until ctx expires and hand back a
	// deadline error, which would make an ordinary SIGTERM look like a crash
	// to whatever supervises this process. We report that timeout as success:
	// the caller is on its way out regardless, and the OS reclaims the socket
	// once the process exits. The fix must return promptly with no error even
	// though the deadline given is far shorter than the peer's silence — it
	// does not need to, and must not try to, sever the connection itself (see
	// Shutdown's doc comment for why forcing it is unsafe for implicit TLS).
	srv, err := New(testConfig(), &fakeDeliverer{known: map[string]forward.Route{}},
		slog.New(slog.NewTextHandler(io.Discard, nil)))
	require.NoError(t, err)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)

	serveDone := make(chan error, 1)
	go func() { serveDone <- srv.Serve(ln) }()

	// A connected but silent peer: past the initial handshake read, it neither
	// sends nor reads anything, exactly the idle connection that would
	// otherwise hold Shutdown open.
	conn, err := net.Dial("tcp", ln.Addr().String())
	require.NoError(t, err)
	defer func() { _ = conn.Close() }()
	buf := make([]byte, 64)
	_, err = conn.Read(buf) // consume the greeting so the session is fully established
	require.NoError(t, err)

	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()

	start := time.Now()
	err = srv.Shutdown(ctx)
	elapsed := time.Since(start)

	assert.NoError(t, err, "Shutdown must not surface a deadline error on an ordinary timeout")
	assert.Less(t, elapsed, 2*time.Second,
		"Shutdown took %s; it should return shortly after its deadline, not wait out the idle peer", elapsed)

	// go-smtp closes its listeners at the start of Shutdown regardless of
	// whether the deadline is hit, so Serve returns as soon as that happens —
	// independent of whether the idle connection itself is ever closed.
	select {
	case serveErr := <-serveDone:
		assert.NoError(t, serveErr, "Serve should return nil once its listener is closed")
	case <-time.After(2 * time.Second):
		t.Fatal("Serve did not return after Shutdown closed the listener")
	}
}

// resolveErrDeliverer fails every resolution with a fixed error.
type resolveErrDeliverer struct{ err error }

func (d *resolveErrDeliverer) Resolve(context.Context, string) (forward.Route, error) {
	return forward.Route{}, d.err
}

func (d *resolveErrDeliverer) Deliver(context.Context, []forward.Route, []byte, forward.Envelope) error {
	return errors.New("should not be reached")
}

// sendOne runs one complete transaction and returns the DATA result.
func sendOne(t *testing.T, addr, to string) error {
	t.Helper()
	return sendBody(t, addr, to, "Subject: hi\r\n\r\nbody\r\n")
}

// sendBody is sendOne with a caller-chosen message body, for the tests that
// care what the session did to the bytes on their way through.
func sendBody(t *testing.T, addr, to, body string) error {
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

// assertSMTPCode checks the numeric reply code the server sent.
func assertSMTPCode(t *testing.T, err error, want int) {
	t.Helper()

	var smtpErr *smtp.SMTPError
	if errors.As(err, &smtpErr) {
		assert.Equal(t, want, smtpErr.Code, "reply was %q", err)
		return
	}
	// go-smtp's client surfaces some replies as a plain error whose text starts
	// with the code.
	assert.True(t, strings.HasPrefix(err.Error(), strconv.Itoa(want)),
		"expected a %d reply, got %q", want, err)
}
