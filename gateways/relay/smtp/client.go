// Package smtp implements forward.Relay over an outbound SMTP connection
// using emersion/go-smtp's client. It lives under gateways/ and therefore
// must not import anything under app/ — that is why it defines its own
// TLSMode instead of reusing app/smtpd's.
package smtp

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"time"

	"github.com/emersion/go-sasl"
	gosmtp "github.com/emersion/go-smtp"
	"github.com/mailvault/mailvault/domain/forward"
)

// TLSMode selects how the client secures the outbound connection.
type TLSMode string

const (
	// TLSOff sends the transaction in plaintext.
	TLSOff TLSMode = "off"
	// TLSStartTLS requires the server to advertise STARTTLS; the connection
	// fails closed (no command is ever sent in plaintext) when it does not.
	TLSStartTLS TLSMode = "starttls"
	// TLSImplicit dials directly over TLS (SMTPS), before any SMTP command.
	TLSImplicit TLSMode = "implicit"
)

// Config configures a Client.
type Config struct {
	Addr     string // host:port, required
	TLSMode  TLSMode
	Username string // empty disables AUTH
	Password string
	HeloName string        // EHLO argument; required
	Timeout  time.Duration // whole transaction; required > 0
}

// Client relays outbound mail over SMTP. It implements forward.Relay.
type Client struct {
	cfg Config
	log *slog.Logger
}

var _ forward.Relay = (*Client)(nil)

// New validates cfg and builds a Client.
func New(cfg Config, log *slog.Logger) (*Client, error) {
	if _, _, err := net.SplitHostPort(cfg.Addr); err != nil {
		return nil, fmt.Errorf("relay: invalid addr %q: %w", cfg.Addr, err)
	}
	switch cfg.TLSMode {
	case TLSOff, TLSStartTLS, TLSImplicit:
	default:
		return nil, fmt.Errorf("relay: unknown tls mode %q", cfg.TLSMode)
	}
	if cfg.HeloName == "" {
		return nil, fmt.Errorf("relay: helo name is required")
	}
	if cfg.Timeout <= 0 {
		return nil, fmt.Errorf("relay: timeout must be positive")
	}
	return &Client{cfg: cfg, log: log}, nil
}

// Send delivers one message, header and then raw, to every address in to in
// a single SMTP transaction, returning one Outcome per recipient in the same
// order. The two are written to the relay one after the other and are never
// joined here: see forward.Relay. A non-nil error
// means the transaction itself failed (dial, auth, MAIL, or a transport
// error) before per-recipient outcomes could be determined; per-recipient
// SMTP rejections are instead carried in the returned Outcomes.
//
// When ctx expires or is cancelled, the returned error wraps ctx.Err() so
// errors.Is(err, context.DeadlineExceeded) holds. That is not cosmetic: Send
// aborts by closing the connection underneath go-smtp (see the AfterFunc
// below), so the error the client actually reports is "use of closed network
// connection" — a caller reading that would go hunting for a network fault
// instead of the deadline it set itself.
func (c *Client) Send(ctx context.Context, from string, to []string, header string, raw []byte) ([]forward.Outcome, error) {
	ctx, cancel := context.WithTimeout(ctx, c.cfg.Timeout)
	defer cancel()

	host, _, err := net.SplitHostPort(c.cfg.Addr)
	if err != nil {
		return nil, fmt.Errorf("relay: invalid addr %q: %w", c.cfg.Addr, err)
	}

	dialer := &net.Dialer{}
	conn, err := dialer.DialContext(ctx, "tcp", c.cfg.Addr)
	if err != nil {
		if abort := ctxAbort(ctx); abort != nil {
			return nil, abort
		}
		return nil, fmt.Errorf("relay: dial: %w", err)
	}
	defer func() { _ = conn.Close() }()

	// Bind the whole transaction to ctx: go-smtp's own per-command timeouts
	// are not context-aware, so an explicit deadline plus a close-on-cancel
	// hook is what makes ctx cancellation actually abort the connection.
	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	}
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()

	smtpConn := conn
	var client *gosmtp.Client

	switch c.cfg.TLSMode {
	case TLSImplicit:
		tlsConn := tls.Client(conn, &tls.Config{ServerName: host, MinVersion: tls.VersionTLS12})
		if err := tlsConn.HandshakeContext(ctx); err != nil {
			if abort := ctxAbort(ctx); abort != nil {
				return nil, abort
			}
			return nil, fmt.Errorf("relay: tls handshake: %w", err)
		}
		smtpConn = tlsConn
		client = gosmtp.NewClient(smtpConn)
	case TLSStartTLS:
		client, err = gosmtp.NewClientStartTLS(smtpConn, &tls.Config{ServerName: host, MinVersion: tls.VersionTLS12})
		if err != nil {
			if abort := ctxAbort(ctx); abort != nil {
				return nil, abort
			}
			return nil, fmt.Errorf("relay: starttls: %w", err)
		}
	default: // TLSOff
		client = gosmtp.NewClient(smtpConn)
	}

	client.CommandTimeout = c.cfg.Timeout
	client.SubmissionTimeout = c.cfg.Timeout

	if err := client.Hello(c.cfg.HeloName); err != nil {
		if abort := ctxAbort(ctx); abort != nil {
			return nil, abort
		}
		return nil, fmt.Errorf("relay: hello: %w", err)
	}

	if c.cfg.Username != "" {
		if err := client.Auth(sasl.NewPlainClient("", c.cfg.Username, c.cfg.Password)); err != nil {
			if abort := ctxAbort(ctx); abort != nil {
				return nil, abort
			}
			return nil, fmt.Errorf("relay: auth: %w", err)
		}
	}

	if err := client.Mail(from, nil); err != nil {
		if abort := ctxAbort(ctx); abort != nil {
			return nil, abort
		}
		return nil, fmt.Errorf("relay: mail from: %w", err)
	}

	outcomes := make([]forward.Outcome, len(to))
	accepted := make([]int, 0, len(to))
	for i, addr := range to {
		outcomes[i].Destination = addr
		if err := client.Rcpt(addr, nil); err != nil {
			var smtpErr *gosmtp.SMTPError
			if errors.As(err, &smtpErr) {
				outcomes[i].Err = relayErrorFrom(smtpErr)
				continue
			}
			if abort := ctxAbort(ctx); abort != nil {
				return nil, abort
			}
			return nil, fmt.Errorf("relay: rcpt: %w", err)
		}
		accepted = append(accepted, i)
	}

	if len(accepted) == 0 {
		_ = client.Quit()
		c.logSend(len(to), len(header)+len(raw))
		return outcomes, nil
	}

	w, err := client.Data()
	if err == nil {
		// One after the other into the same DATA. The writer keeps track of
		// where a line starts across the two, and header ends at the end of
		// a line.
		_, werr := io.WriteString(w, header)
		if werr == nil {
			_, werr = w.Write(raw)
		}
		cerr := w.Close()
		if werr != nil {
			err = werr
		} else {
			err = cerr
		}
	}
	if err != nil {
		var smtpErr *gosmtp.SMTPError
		if errors.As(err, &smtpErr) {
			relayErr := relayErrorFrom(smtpErr)
			for _, i := range accepted {
				outcomes[i].Err = relayErr
			}
			_ = client.Quit()
			c.logSend(len(to), len(header)+len(raw))
			return outcomes, nil
		}
		if abort := ctxAbort(ctx); abort != nil {
			return nil, abort
		}
		return nil, fmt.Errorf("relay: data: %w", err)
	}

	_ = client.Quit()
	c.logSend(len(to), len(header)+len(raw))
	return outcomes, nil
}

// ctxAbort returns the ctx-shaped error to report instead of err, or nil if
// ctx is still live and err should be reported as-is. See Send's doc comment.
func ctxAbort(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("relay: %w", err)
	}
	return nil
}

func (c *Client) logSend(recipients, bytes int) {
	c.log.Debug("relay send",
		slog.String("addr", c.cfg.Addr),
		slog.Int("recipients", recipients),
		slog.Int("bytes", bytes),
	)
}

func relayErrorFrom(e *gosmtp.SMTPError) *forward.RelayError {
	return &forward.RelayError{Code: e.Code, Permanent: e.Code >= 500, Msg: e.Message}
}
