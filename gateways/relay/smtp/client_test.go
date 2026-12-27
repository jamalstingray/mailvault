package smtp

import (
	"context"
	"io"
	"log/slog"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/emersion/go-sasl"
	gosmtp "github.com/emersion/go-smtp"
	"github.com/mailvault/mailvault/domain/forward"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// recordingBackend is a go-smtp server backend that records one transaction
// and can be told to refuse specific recipients or the DATA phase.
type recordingBackend struct {
	mu         sync.Mutex
	rejectRcpt map[string]*gosmtp.SMTPError // recipient -> reply
	rejectData *gosmtp.SMTPError
	allowAuth  bool

	from       string
	rcpts      []string
	data       []byte
	authed     string // username seen in AUTH PLAIN
	dataCalled bool
}

func (b *recordingBackend) NewSession(_ *gosmtp.Conn) (gosmtp.Session, error) {
	return &recSession{b: b}, nil
}

type recSession struct{ b *recordingBackend }

func (s *recSession) AuthMechanisms() []string {
	if s.b.allowAuth {
		return []string{sasl.Plain}
	}
	return nil
}
func (s *recSession) Auth(mech string) (sasl.Server, error) {
	return sasl.NewPlainServer(func(_, username, _ string) error {
		s.b.mu.Lock()
		defer s.b.mu.Unlock()
		s.b.authed = username
		return nil
	}), nil
}
func (s *recSession) Mail(from string, _ *gosmtp.MailOptions) error {
	s.b.mu.Lock()
	defer s.b.mu.Unlock()
	s.b.from = from
	return nil
}
func (s *recSession) Rcpt(to string, _ *gosmtp.RcptOptions) error {
	s.b.mu.Lock()
	defer s.b.mu.Unlock()
	if e, ok := s.b.rejectRcpt[to]; ok {
		return e
	}
	s.b.rcpts = append(s.b.rcpts, to)
	return nil
}
func (s *recSession) Data(r io.Reader) error {
	s.b.mu.Lock()
	defer s.b.mu.Unlock()
	s.b.dataCalled = true
	if s.b.rejectData != nil {
		_, _ = io.ReadAll(r)
		return s.b.rejectData
	}
	d, err := io.ReadAll(r)
	s.b.data = d
	return err
}
func (s *recSession) Reset()        {}
func (s *recSession) Logout() error { return nil }

func startServer(t *testing.T, b *recordingBackend) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	srv := gosmtp.NewServer(b)
	srv.Domain = "relay.test"
	srv.AllowInsecureAuth = true
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })
	return ln.Addr().String()
}

func newClient(t *testing.T, addr string, mode TLSMode, user, pass string) *Client {
	t.Helper()
	c, err := New(Config{Addr: addr, TLSMode: mode, Username: user, Password: pass, HeloName: "mx.test", Timeout: 5 * time.Second},
		slog.New(slog.NewTextHandler(io.Discard, nil)))
	require.NoError(t, err)
	return c
}

var raw = []byte("Subject: t\r\n\r\nhello\r\n")

func TestSend_HappyPathRelaysEnvelopeAndBytes(t *testing.T) {
	b := &recordingBackend{}
	c := newClient(t, startServer(t, b), TLSOff, "", "")
	out, err := c.Send(context.Background(), "bounce@mx.test", []string{"a@dest.test", "b@dest.test"}, "", raw)
	require.NoError(t, err)
	require.Len(t, out, 2)
	assert.NoError(t, out[0].Err)
	assert.NoError(t, out[1].Err)
	assert.Equal(t, "bounce@mx.test", b.from)
	assert.Equal(t, []string{"a@dest.test", "b@dest.test"}, b.rcpts)
	assert.Equal(t, raw, b.data)
}

func TestSend_PerRecipientRejectionIsRecordedAndOthersProceed(t *testing.T) {
	b := &recordingBackend{rejectRcpt: map[string]*gosmtp.SMTPError{
		"bad@dest.test": {Code: 550, EnhancedCode: gosmtp.EnhancedCode{5, 1, 1}, Message: "no such user"},
	}}
	c := newClient(t, startServer(t, b), TLSOff, "", "")
	out, err := c.Send(context.Background(), "bounce@mx.test", []string{"bad@dest.test", "ok@dest.test"}, "", raw)
	require.NoError(t, err)
	var re *forward.RelayError
	require.ErrorAs(t, out[0].Err, &re)
	assert.Equal(t, 550, re.Code)
	assert.True(t, re.Permanent)
	assert.NoError(t, out[1].Err)
	assert.Equal(t, raw, b.data)
}

func TestSend_4xxRecipientIsTemporary(t *testing.T) {
	b := &recordingBackend{rejectRcpt: map[string]*gosmtp.SMTPError{
		"slow@dest.test": {Code: 451, EnhancedCode: gosmtp.EnhancedCode{4, 7, 1}, Message: "greylisted"},
	}}
	c := newClient(t, startServer(t, b), TLSOff, "", "")
	out, err := c.Send(context.Background(), "bounce@mx.test", []string{"slow@dest.test"}, "", raw)
	require.NoError(t, err)
	var re *forward.RelayError
	require.ErrorAs(t, out[0].Err, &re)
	assert.False(t, re.Permanent)
}

func TestSend_AllRecipientsRejectedSkipsData(t *testing.T) {
	b := &recordingBackend{rejectRcpt: map[string]*gosmtp.SMTPError{
		"x@dest.test": {Code: 550, Message: "no"},
	}}
	c := newClient(t, startServer(t, b), TLSOff, "", "")
	out, err := c.Send(context.Background(), "bounce@mx.test", []string{"x@dest.test"}, "", raw)
	require.NoError(t, err)
	assert.Error(t, out[0].Err)
	assert.False(t, b.dataCalled)
}

func TestSend_DataRejectionAppliesToEveryAcceptedRecipient(t *testing.T) {
	b := &recordingBackend{rejectData: &gosmtp.SMTPError{Code: 552, Message: "too big"}}
	c := newClient(t, startServer(t, b), TLSOff, "", "")
	out, err := c.Send(context.Background(), "bounce@mx.test", []string{"a@dest.test", "b@dest.test"}, "", raw)
	require.NoError(t, err)
	for _, o := range out {
		var re *forward.RelayError
		require.ErrorAs(t, o.Err, &re)
		assert.Equal(t, 552, re.Code)
		assert.True(t, re.Permanent)
	}
}

func TestSend_StartTLSNotAdvertisedFailsClosed(t *testing.T) {
	b := &recordingBackend{}
	c := newClient(t, startServer(t, b), TLSStartTLS, "", "")
	_, err := c.Send(context.Background(), "bounce@mx.test", []string{"a@dest.test"}, "", raw)
	require.Error(t, err)
	assert.Empty(t, b.rcpts, "no RCPT may be sent over plaintext when STARTTLS was required")
}

func TestSend_AuthPlainIsSentWhenConfigured(t *testing.T) {
	b := &recordingBackend{allowAuth: true}
	c := newClient(t, startServer(t, b), TLSOff, "relayuser", "secret")
	_, err := c.Send(context.Background(), "bounce@mx.test", []string{"a@dest.test"}, "", raw)
	require.NoError(t, err)
	assert.Equal(t, "relayuser", b.authed)
}

func TestSend_ConnectionRefusedIsAnError(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	addr := ln.Addr().String()
	require.NoError(t, ln.Close())
	c := newClient(t, addr, TLSOff, "", "")
	_, err = c.Send(context.Background(), "bounce@mx.test", []string{"a@dest.test"}, "", raw)
	assert.Error(t, err)
}

func TestSend_CancelledContextAborts(t *testing.T) {
	// A listener that accepts and never speaks: the client must give up when
	// ctx is cancelled rather than waiting for go-smtp's own 5-minute default.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			defer func() { _ = c.Close() }()
		}
	}()
	c := newClient(t, ln.Addr().String(), TLSOff, "", "")
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	start := time.Now()
	_, err = c.Send(ctx, "bounce@mx.test", []string{"a@dest.test"}, "", raw)
	require.Error(t, err)
	assert.Less(t, time.Since(start), 3*time.Second)
	// The error must name the deadline, not whatever the closed socket
	// reported. Send aborts a cancelled transaction by closing the connection
	// underneath go-smtp, so the raw error is "use of closed network
	// connection" — a caller reading that would go looking for a network
	// fault instead of a timeout it set itself.
	assert.ErrorIs(t, err, context.DeadlineExceeded)
	assert.Contains(t, err.Error(), "relay: ")
}

// TestSend_DotStuffedBodyRoundTripsByteIdentical pins byte identity through
// the transport that actually carries it, not through a fake Relay.
//
// SMTP's own framing is the thing most likely to break byte identity without
// anyone noticing: the client must dot-stuff any line beginning with "." so
// it cannot be mistaken for the end-of-data marker, and the receiver must
// undo exactly that. Get either side wrong and a message with a line
// starting "." arrives with a dot added or removed — invisible in a body,
// fatal to the sender's DKIM signature, which is the whole reason byte
// identity matters. A fake relay cannot catch this at all: it never sees
// the wire.
func TestSend_DotStuffedBodyRoundTripsByteIdentical(t *testing.T) {
	// A lone "." line is the end-of-data marker itself; "..double" checks
	// that the un-stuffing is not applied twice; the header block is there so
	// this is a real message rather than a fragment.
	body := []byte("Subject: dots\r\n" +
		"\r\n" +
		".leading dot line\r\n" +
		"..double leading dot line\r\n" +
		".\r\n" +
		"ordinary line\r\n")

	b := &recordingBackend{}
	c := newClient(t, startServer(t, b), TLSOff, "", "")
	out, err := c.Send(context.Background(), "bounce@mx.test", []string{"a@dest.test"}, "", body)
	require.NoError(t, err)
	require.Len(t, out, 1)
	assert.NoError(t, out[0].Err)
	assert.Equal(t, body, b.data, "dot-stuffing must round-trip byte for byte")
}

// TestSend_BareLFAndMissingFinalCRLFAreNormalised records the two — and only
// two — ways the outbound leg is NOT byte-identical, so a future change to
// either is a failing test rather than a silent DKIM breakage.
//
// Both come from net/textproto's DotWriter, which go-smtp's client uses: it
// rewrites a bare LF to CRLF, and terminates an unterminated final line.
// Neither is reachable from the inbound path — go-smtp's server reads DATA up
// to CRLF "." CRLF and preserves CRLF exactly, so a message that arrived over
// SMTP always ends in CRLF and carries no bare LF the sender did not send as
// CRLF already — which is why these are documented caveats (docs/smtp.md)
// rather than bugs. They matter to anyone calling Send directly.
func TestSend_BareLFAndMissingFinalCRLFAreNormalised(t *testing.T) {
	for _, tc := range []struct {
		name string
		body string
		want string
	}{
		{"bare LF becomes CRLF", "Subject: t\r\n\r\nbare\nlf\r\n", "Subject: t\r\n\r\nbare\r\nlf\r\n"},
		{"unterminated final line gains CRLF", "Subject: t\r\n\r\nno trailing", "Subject: t\r\n\r\nno trailing\r\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b := &recordingBackend{}
			c := newClient(t, startServer(t, b), TLSOff, "", "")
			_, err := c.Send(context.Background(), "bounce@mx.test", []string{"a@dest.test"}, "", []byte(tc.body))
			require.NoError(t, err)
			assert.Equal(t, tc.want, string(b.data))
		})
	}
}

func TestNew_ValidatesConfig(t *testing.T) {
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	_, err := New(Config{Addr: "nohost", TLSMode: TLSOff, HeloName: "x", Timeout: time.Second}, log)
	assert.Error(t, err, "addr must be host:port")
	_, err = New(Config{Addr: "h:25", TLSMode: "tls", HeloName: "x", Timeout: time.Second}, log)
	assert.Error(t, err, "unknown tls mode")
	_, err = New(Config{Addr: "h:25", TLSMode: TLSOff, HeloName: "", Timeout: time.Second}, log)
	assert.Error(t, err, "helo name required")
	_, err = New(Config{Addr: "h:25", TLSMode: TLSOff, HeloName: "x", Timeout: 0}, log)
	assert.Error(t, err, "timeout must be positive")
}

// TestSend_NullSenderIsRelayedAsNullReversePath pins the wire behaviour
// domain/forward relies on when it preserves a null reverse-path (RFC 5321
// §4.5.5): an empty from must reach the relay as `MAIL FROM:<>`, which
// go-smtp's server hands the backend as an empty address — not as a literal
// "<>", and not as some substituted default.
func TestSend_NullSenderIsRelayedAsNullReversePath(t *testing.T) {
	b := &recordingBackend{}
	c := newClient(t, startServer(t, b), TLSOff, "", "")
	out, err := c.Send(context.Background(), "", []string{"a@dest.test"}, "", raw)
	require.NoError(t, err)
	require.Len(t, out, 1)
	assert.NoError(t, out[0].Err)
	assert.Equal(t, "", b.from, "MAIL FROM:<> must arrive as an empty reverse-path")
	assert.Equal(t, []string{"a@dest.test"}, b.rcpts)
	assert.Equal(t, raw, b.data)
}

// The message a relay gets is the header and then the message, as if they
// had been joined first: every byte, in order, with a line that begins with
// a dot arriving as it was sent, wherever it falls.
func TestSend_TheHeaderAndTheMessageArriveAsOneMessage(t *testing.T) {
	const header = "Received: from a by b; Fri, 04 Sep 2026 12:00:00 +0000\r\n" +
		"Authentication-Results: mx.test; spf=pass\r\n"

	for name, message := range map[string]string{
		"an ordinary message":              "Subject: t\r\n\r\nhello\r\n",
		"a message that begins with a dot": ".hidden: x\r\nSubject: t\r\n\r\n.\r\n..\r\nend\r\n",
		"a message with no header":         "\r\njust a body\r\n",
	} {
		t.Run(name, func(t *testing.T) {
			b := &recordingBackend{}
			c := newClient(t, startServer(t, b), TLSOff, "", "")

			out, err := c.Send(context.Background(), "bounce@mx.test", []string{"a@dest.test"}, header, []byte(message))
			require.NoError(t, err)
			require.NoError(t, out[0].Err)

			b.mu.Lock()
			defer b.mu.Unlock()
			assert.Equal(t, header+message, string(b.data))
		})
	}
}
