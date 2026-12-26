package daemon

import (
	"context"
	"io"
	"log/slog"
	"net"
	"net/http"
	"testing"
	"time"

	"github.com/mailvault/mailvault/app/api"
	"github.com/mailvault/mailvault/app/smtpd"
	"github.com/mailvault/mailvault/internal/testpg"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestRunGracefulShutdownReturnsNil(t *testing.T) {
	// Listeners are injected rather than bound from an address, which removes
	// the bind-close-rebind race the previous version of this test relied on:
	// between closing the probe listener and Run binding the same port,
	// anything else on the machine could take it.
	httpLn, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	smtpLn, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)

	smtpSrv, err := smtpd.New(smtpd.Config{
		Hostname: "mail.test", TLSMode: smtpd.TLSOff,
		MaxMessageBytes: 1 << 20, MaxRecipients: 5,
		ReadTimeout: time.Second, WriteTimeout: time.Second,
		OpTimeout: time.Second,
	}, stubDeliverer{}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	require.NoError(t, err)

	cfg := Config{Environment: "test", ShutdownTimeout: 5 * time.Second}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	errCh := make(chan error, 1)
	go func() {
		errCh <- run(ctx, cfg, deps{
			log:     slog.New(slog.NewTextHandler(io.Discard, nil)),
			httpLn:  httpLn,
			smtpLn:  smtpLn,
			smtpSrv: smtpSrv,
			handler: newRouter(cfg, api.Services{}, nil, discardLogger()),
		})
	}()

	// Both listeners are already bound, so the servers are reachable as soon
	// as Run picks them up. Poll /healthz to confirm the HTTP side is serving.
	deadline := time.Now().Add(5 * time.Second)
	for {
		if time.Now().After(deadline) {
			t.Fatal("server did not start within 5 seconds")
		}
		resp, err := http.Get("http://" + httpLn.Addr().String() + "/healthz")
		if err == nil {
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				break
			}
		}
		time.Sleep(10 * time.Millisecond)
	}

	cancel()

	select {
	case err := <-errCh:
		assert.NoError(t, err, "Run should return nil on graceful shutdown")
	case <-time.After(5 * time.Second):
		t.Fatal("Run did not return within 5 seconds after context cancel")
	}
}

func TestRunReturnsNilWhenAnIdleHTTPConnectionIsHeldOpenAcrossShutdown(t *testing.T) {
	// A raw connection that never sends a request sits in http.Server's
	// StateNew for its first 5 seconds, which closeIdleConns treats as NOT
	// idle — so http.Server.Shutdown blocks until its context expires and then
	// returns context.DeadlineExceeded. Regression coverage for the bug where
	// SMTP's Shutdown call was given the only shutdown context and could
	// exhaust it before HTTP's own Shutdown call ever ran, handing HTTP an
	// already-dead context and guaranteeing exactly this failure. run must
	// give HTTP its own fresh budget and fall back to a real force-close
	// rather than let the deadline escape as an error.
	httpLn, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	smtpLn, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)

	smtpSrv, err := smtpd.New(smtpd.Config{
		Hostname: "mail.test", TLSMode: smtpd.TLSOff,
		MaxMessageBytes: 1 << 20, MaxRecipients: 5,
		ReadTimeout: time.Second, WriteTimeout: time.Second,
		OpTimeout: time.Second,
	}, stubDeliverer{}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	require.NoError(t, err)

	// Short on purpose: the test must not wait out closeIdleConns' 5-second
	// StateNew grace period, only prove that whatever budget is given is
	// honoured rather than escaping as an error.
	cfg := Config{Environment: "test", ShutdownTimeout: 200 * time.Millisecond}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	errCh := make(chan error, 1)
	go func() {
		errCh <- run(ctx, cfg, deps{
			log:     slog.New(slog.NewTextHandler(io.Discard, nil)),
			httpLn:  httpLn,
			smtpLn:  smtpLn,
			smtpSrv: smtpSrv,
			handler: newRouter(cfg, api.Services{}, nil, discardLogger()),
		})
	}()

	deadline := time.Now().Add(5 * time.Second)
	for {
		if time.Now().After(deadline) {
			t.Fatal("server did not start within 5 seconds")
		}
		resp, err := http.Get("http://" + httpLn.Addr().String() + "/healthz")
		if err == nil {
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				break
			}
		}
		time.Sleep(10 * time.Millisecond)
	}

	// An idle peer: connected, never sends a request. This is what pins
	// http.Server in StateNew for closeIdleConns.
	idle, err := net.Dial("tcp", httpLn.Addr().String())
	require.NoError(t, err)
	defer func() { _ = idle.Close() }()

	cancel()

	select {
	case err := <-errCh:
		assert.NoError(t, err, "run should return nil even when an idle HTTP peer forces a force-close fallback")
	case <-time.After(5 * time.Second):
		t.Fatal("run did not return within 5 seconds after context cancel")
	}
}

func TestRunListenerErrorPropagates(t *testing.T) {
	if testing.Short() {
		t.Skip("requires docker")
	}

	// build's own pool.Ping runs before either listener is bound, so a dead
	// DatabaseURL would make Run fail there instead of ever reaching the
	// bind — proving nothing about listener-bind failures. Use a real,
	// reachable database so the ping succeeds and Run's bind attempt is what
	// actually fails.
	pool, dsn := testpg.Start(t)
	pool.Close()

	// Keep a port occupied so Run's own bind fails.
	occupied, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer func() { _ = occupied.Close() }()

	cfg := withInboxDefaults(Config{
		Environment:     "test",
		ShutdownTimeout: time.Second,
		HTTPAddress:     occupied.Addr().String(),
		SMTPAddress:     "127.0.0.1:0",
		SMTPTLSMode:     "off",
		SMTPHostname:    "mx.test",
		SMTPOpTimeout:   time.Second,
		DatabaseURL:     dsn,

		// Set so build takes the configured-relay path and this test's
		// output stays free of the development-only "RELAY_ADDRESS is
		// empty" warning. Nothing here ever dials it.
		RelayAddress: "127.0.0.1:2525",
		RelayTLSMode: "starttls",
		RelayTimeout: 60 * time.Second,
	})

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// Assert on the cause, not just that Run failed: without this, a bind
	// error and a ping error look identical to the bare assert.Error this
	// test used to make, and an implementation that swallowed bind errors
	// entirely could pass it too.
	err = Run(ctx, cfg)
	require.Error(t, err)
	require.ErrorContains(t, err, occupied.Addr().String())
}

func TestRunPropagatesADatabasePingFailure(t *testing.T) {
	// Sibling to TestRunListenerErrorPropagates: this one proves build's own
	// pool.Ping (daemon.go) surfaces as Run's error, which previously had no
	// coverage of its own — the listener-bind test used to pass for this
	// reason instead, by accident.
	httpAddr := freeAddr(t)
	smtpAddr := freeAddr(t)

	cfg := withInboxDefaults(Config{
		Environment:     "test",
		ShutdownTimeout: time.Second,
		HTTPAddress:     httpAddr,
		SMTPAddress:     smtpAddr,
		SMTPTLSMode:     "off",
		SMTPOpTimeout:   time.Second,
		// Both ports are free, so nothing stops Run reaching build's
		// pool.Ping — a dead database is the only thing that can fail here.
		DatabaseURL: "postgres://nobody@127.0.0.1:1/nothing?sslmode=disable",
	})

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	err := Run(ctx, cfg)
	require.Error(t, err)
	require.ErrorContains(t, err, "database")
}
