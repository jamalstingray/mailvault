package smtpd

import (
	"bytes"
	"crypto/tls"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mailvault/mailvault/internal/testcert"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// servedSerial dials addr with TLS (InsecureSkipVerify, it is a test cert),
// completes the handshake, and returns the leaf serial the server presented.
func servedSerial(t *testing.T, addr string) int64 {
	t.Helper()

	conn, err := tls.Dial("tcp", addr, &tls.Config{InsecureSkipVerify: true}) //nolint:gosec // test dials a self-signed test certificate
	require.NoError(t, err)
	defer func() { _ = conn.Close() }()

	require.NoError(t, conn.Handshake())

	certs := conn.ConnectionState().PeerCertificates
	require.NotEmpty(t, certs)

	return certs[0].SerialNumber.Int64()
}

// acceptAndHandshakeForever accepts connections on ln until it is closed,
// completing the TLS handshake on each so the dialing client observes
// whichever certificate the server currently has loaded. Used by tests that
// dial the same listener more than once to observe a certificate reload.
func acceptAndHandshakeForever(ln net.Listener) {
	for {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		go func() {
			if tlsConn, ok := c.(*tls.Conn); ok {
				_ = tlsConn.Handshake()
			}
			_ = c.Close()
		}()
	}
}

// bumpMTime rewrites path's modification time forward, so a rewrite that
// happens fast enough to land on the same timestamp (coarse filesystem mtime
// resolution) is still observed as a change.
func bumpMTime(t *testing.T, path string) {
	t.Helper()

	future := time.Now().Add(2 * time.Second)
	require.NoError(t, os.Chtimes(path, future, future))
}

func TestBuildTLSConfigOffReturnsNil(t *testing.T) {
	// nil is load-bearing: go-smtp advertises STARTTLS if and only if
	// Server.TLSConfig is non-nil. Returning an empty *tls.Config here would
	// advertise STARTTLS and then fail every handshake.
	got, err := buildTLSConfig(Config{TLSMode: TLSOff})

	require.NoError(t, err)
	assert.Nil(t, got)
}

func TestBuildTLSConfigLoadsTheCertificate(t *testing.T) {
	certPath, keyPath := testcert.Write(t, t.TempDir(), 1, "mail.test")

	for _, mode := range []TLSMode{TLSStartTLS, TLSImplicit} {
		got, err := buildTLSConfig(Config{
			TLSMode: mode, TLSCert: certPath, TLSKey: keyPath, Hostname: "mail.test",
		})

		require.NoError(t, err, "mode %s", mode)
		require.NotNil(t, got)
		require.NotNil(t, got.GetCertificate, "mode %s", mode)

		cert, err := got.GetCertificate(nil)
		require.NoError(t, err, "mode %s", mode)
		require.NotNil(t, cert.Leaf, "mode %s", mode)
		assert.Equal(t, int64(1), cert.Leaf.SerialNumber.Int64(), "mode %s", mode)
		assert.Equal(t, uint16(tls.VersionTLS12), got.MinVersion)
	}
}

func TestBuildTLSConfigRejectsAMissingCertificate(t *testing.T) {
	// Failing closed matters: silently falling back to plaintext would mean an
	// operator who asked for TLS is served without it and never finds out.
	for _, mode := range []TLSMode{TLSStartTLS, TLSImplicit} {
		_, err := buildTLSConfig(Config{TLSMode: mode})
		assert.Error(t, err, "mode %s with no cert paths", mode)

		_, err = buildTLSConfig(Config{TLSMode: mode, TLSCert: "/nonexistent/cert.pem", TLSKey: "/nonexistent/key.pem"})
		assert.Error(t, err, "mode %s with unreadable cert files", mode)
	}
}

func TestBuildTLSConfigRejectsAnUnknownMode(t *testing.T) {
	_, err := buildTLSConfig(Config{TLSMode: "yes-please"})
	assert.Error(t, err)

	// The empty string is the most likely typo — an unset env var. It must not
	// silently mean "off".
	_, err = buildTLSConfig(Config{TLSMode: ""})
	assert.Error(t, err)
}

func TestBuildTLSConfig_UsesGetCertificateNotStaticCertificates(t *testing.T) {
	certPath, keyPath := testcert.Write(t, t.TempDir(), 1, "mail.test")

	got, err := buildTLSConfig(Config{
		TLSMode: TLSStartTLS, TLSCert: certPath, TLSKey: keyPath, Hostname: "mail.test",
	})

	require.NoError(t, err)
	require.NotNil(t, got)
	assert.NotNil(t, got.GetCertificate)
	assert.Empty(t, got.Certificates)
	assert.Equal(t, uint16(tls.VersionTLS12), got.MinVersion)
}

func TestListenWrapsTheSocketOnlyForImplicitTLS(t *testing.T) {
	certPath, keyPath := testcert.Write(t, t.TempDir(), 1, "mail.test")

	base := Config{Addr: "127.0.0.1:0", Hostname: "mail.test", TLSCert: certPath, TLSKey: keyPath}

	plainModes := []TLSMode{TLSOff, TLSStartTLS}
	for _, mode := range plainModes {
		cfg := base
		cfg.TLSMode = mode

		ln, err := Listen(cfg)
		require.NoError(t, err, "mode %s", mode)

		// A plaintext listener hands back a raw connection: a TLS client
		// handshake against it must fail.
		go func() {
			c, err := ln.Accept()
			if err == nil {
				_ = c.Close()
			}
		}()
		conn, err := tls.Dial("tcp", ln.Addr().String(), &tls.Config{InsecureSkipVerify: true}) //nolint:gosec // test
		if err == nil {
			_ = conn.Close()
		}
		assert.Error(t, err, "mode %s must not speak TLS at the socket level", mode)
		require.NoError(t, ln.Close())
	}

	cfg := base
	cfg.TLSMode = TLSImplicit

	ln, err := Listen(cfg)
	require.NoError(t, err)
	defer func() { _ = ln.Close() }()

	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		// Force the handshake to complete, then drop the connection.
		_ = c.(*tls.Conn).Handshake()
		_ = c.Close()
	}()

	conn, err := tls.Dial("tcp", ln.Addr().String(), &tls.Config{InsecureSkipVerify: true}) //nolint:gosec // test
	require.NoError(t, err, "implicit mode must complete a TLS handshake at the socket level")
	require.NoError(t, conn.Close())
}

func TestCertReloader_InitialLoadFailureIsFatal(t *testing.T) {
	dir := t.TempDir()
	certPath, _ := testcert.Write(t, dir, 1, "mail.test")
	missingKeyPath := filepath.Join(dir, "does-not-exist-key.pem")

	r, err := newCertReloader(certPath, missingKeyPath, slog.Default())

	assert.Error(t, err)
	assert.Nil(t, r)
}

func TestCertReloader_ServesTheLoadedCertificate(t *testing.T) {
	certPath, keyPath := testcert.Write(t, t.TempDir(), 1, "mail.test")

	r, err := newCertReloader(certPath, keyPath, slog.Default())
	require.NoError(t, err)

	cert, err := r.GetCertificate(nil)
	require.NoError(t, err)
	require.NotNil(t, cert.Leaf)
	assert.Equal(t, int64(1), cert.Leaf.SerialNumber.Int64())
}

func TestCertReloader_RewrittenPairIsServedOnNextHandshake(t *testing.T) {
	dir := t.TempDir()
	certPath, keyPath := testcert.Write(t, dir, 1, "mail.test")

	cfg := Config{
		Addr:     "127.0.0.1:0",
		Hostname: "mail.test",
		TLSMode:  TLSImplicit,
		TLSCert:  certPath,
		TLSKey:   keyPath,
	}

	ln, err := Listen(cfg)
	require.NoError(t, err)
	defer func() { _ = ln.Close() }()

	go acceptAndHandshakeForever(ln)

	require.Equal(t, int64(1), servedSerial(t, ln.Addr().String()))

	// Overwrite both files in place with a serial-2 pair.
	testcert.Write(t, dir, 2, "mail.test")
	bumpMTime(t, certPath)
	bumpMTime(t, keyPath)

	require.Equal(t, int64(2), servedSerial(t, ln.Addr().String()))
}

func TestCertReloader_BrokenRewriteKeepsTheOldCertificate(t *testing.T) {
	certPath, keyPath := testcert.Write(t, t.TempDir(), 1, "mail.test")

	var logBuf bytes.Buffer
	log := slog.New(slog.NewTextHandler(&logBuf, nil))

	r, err := newCertReloader(certPath, keyPath, log)
	require.NoError(t, err)

	require.NoError(t, os.WriteFile(certPath, []byte("not a certificate"), 0o600))
	bumpMTime(t, certPath)

	cert, err := r.GetCertificate(nil)
	require.NoError(t, err)
	require.NotNil(t, cert.Leaf)
	assert.Equal(t, int64(1), cert.Leaf.SerialNumber.Int64(), "a broken rewrite must not replace the served certificate")
	assert.Equal(t, 1, strings.Count(logBuf.String(), "level=ERROR"), "one failed reload attempt must log exactly one ERROR line")
	assert.NotContains(t, logBuf.String(), "BEGIN", "the log must never contain certificate or key material")

	// Controller ruling: a failed reload deliberately leaves the
	// cached stats untouched, so a SECOND call — the next handshake — must
	// retry the reload and log a SECOND time, not go quiet just because it
	// already logged once. Visibility over quiet failure.
	cert, err = r.GetCertificate(nil)
	require.NoError(t, err)
	require.NotNil(t, cert.Leaf)
	assert.Equal(t, int64(1), cert.Leaf.SerialNumber.Int64(), "the second handshake must still be served the old certificate")
	assert.Equal(t, 2, strings.Count(logBuf.String(), "level=ERROR"), "every subsequent handshake must retry and log again until the files are consistent")
}

func TestCertReloader_MissingFileIsWarnNotError(t *testing.T) {
	certPath, keyPath := testcert.Write(t, t.TempDir(), 1, "mail.test")

	var logBuf bytes.Buffer
	log := slog.New(slog.NewTextHandler(&logBuf, nil))

	r, err := newCertReloader(certPath, keyPath, log)
	require.NoError(t, err)

	// Simulates the file being briefly missing mid-swap: a
	// Kubernetes Secret mount's symlink swap is not atomic with respect to
	// an observer stating both paths.
	require.NoError(t, os.Remove(keyPath))

	cert, err := r.GetCertificate(nil)
	require.NoError(t, err)
	require.NotNil(t, cert.Leaf)
	assert.Equal(t, int64(1), cert.Leaf.SerialNumber.Int64(), "a file missing mid-swap must not disrupt the served certificate")

	assert.Contains(t, logBuf.String(), "level=WARN", "a stat failure must log at Warn, not Error")
	assert.NotContains(t, logBuf.String(), "level=ERROR", "a merely-missing file is not a broken reload")
}

func TestCertReloader_KeyOnlyChangeTriggersReload(t *testing.T) {
	dir := t.TempDir()
	certPath, keyPath := testcert.Write(t, dir, 1, "mail.test")

	var logBuf bytes.Buffer
	log := slog.New(slog.NewTextHandler(&logBuf, nil))

	r, err := newCertReloader(certPath, keyPath, log)
	require.NoError(t, err)

	// Generate a serial-2 pair elsewhere and splice only its key over the
	// original, leaving cert.pem (serial 1) untouched: the resulting pair
	// doesn't match.
	_, mismatchedKeyPath := testcert.Write(t, t.TempDir(), 2, "mail.test")
	newKeyBytes, err := os.ReadFile(mismatchedKeyPath) //nolint:gosec // test fixture path from testcert.Write(t.TempDir()), not attacker-controlled
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(keyPath, newKeyBytes, 0o600)) //nolint:gosec // test fixture bytes read from the same trusted testcert.Write output above
	bumpMTime(t, keyPath)

	cert, err := r.GetCertificate(nil)
	require.NoError(t, err)
	require.NotNil(t, cert.Leaf)
	assert.Equal(t, int64(1), cert.Leaf.SerialNumber.Int64(), "a mismatched pair must not replace the served certificate")

	assert.Contains(t, logBuf.String(), "level=ERROR")
}

func TestCertReloader_GetCertificateIsSafeDuringAConcurrentReload(t *testing.T) {
	dir := t.TempDir()
	certPath, keyPath := testcert.Write(t, dir, 1, "mail.test")

	// A discarding logger, not slog.Default(): testcert.Write rewrites
	// cert.pem and key.pem as two separate, non-atomic os.WriteFile calls, so
	// a hammering goroutine can legitimately observe a torn pair mid-rewrite
	// (new cert, still-old key) and hit the reload-failure path below — that
	// is expected and tolerated by the assertions after wg.Wait(), not a bug
	// to silence, but it would otherwise spew an ERROR line to stderr on
	// every run through slog.Default().
	r, err := newCertReloader(certPath, keyPath, slog.New(slog.NewTextHandler(io.Discard, nil)))
	require.NoError(t, err)

	const (
		goroutines = 20
		iterations = 300
	)

	var wg sync.WaitGroup
	errs := make([]error, goroutines)

	wg.Add(goroutines)
	for i := 0; i < goroutines; i++ {
		go func(i int) {
			defer wg.Done()
			for j := 0; j < iterations; j++ {
				cert, err := r.GetCertificate(nil)
				if err != nil {
					errs[i] = fmt.Errorf("iteration %d: %w", j, err)
					return
				}
				if cert == nil || cert.Leaf == nil {
					errs[i] = fmt.Errorf("iteration %d: nil certificate or leaf", j)
					return
				}
				if serial := cert.Leaf.SerialNumber.Int64(); serial != 1 && serial != 2 {
					errs[i] = fmt.Errorf("iteration %d: unexpected serial %d", j, serial)
					return
				}
			}
		}(i)
	}

	// Rewrite the pair while the goroutines above are still hammering
	// GetCertificate, on the test's own goroutine — require/t.Fatal-family
	// calls are not safe from a spawned goroutine, and testcert.Write and
	// bumpMTime use them. This is what exercises the double-checked-locking
	// branch under the write lock: several goroutines are expected to
	// notice the changed stat at roughly the same time, and all but the
	// first to acquire the lock must find the reload already done.
	testcert.Write(t, dir, 2, "mail.test")
	bumpMTime(t, certPath)
	bumpMTime(t, keyPath)

	wg.Wait()

	for i, err := range errs {
		assert.NoError(t, err, "goroutine %d", i)
	}

	cert, err := r.GetCertificate(nil)
	require.NoError(t, err)
	require.NotNil(t, cert.Leaf)
	assert.Equal(t, int64(2), cert.Leaf.SerialNumber.Int64(), "must have settled on serial 2 once the rewrite is visible")
}
