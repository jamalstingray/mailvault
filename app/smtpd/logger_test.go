package smtpd

import (
	"log/slog"
	"testing"

	"github.com/stretchr/testify/assert"
)

// TestSMTPLogger_PeerHangupsAreDebugNotWarn pins the level go-smtp's
// connection errors are reported at.
//
// A peer that opens the port and goes away without speaking is routine on any
// internet-facing listener, and this deployment manufactures one every ten
// seconds: the readiness probe dials port 2525, gets the 220 greeting, and
// closes without QUIT. Reporting those at warn buried the records that need
// someone to act under roughly 8,600 spurious ones a day. An idle timeout is
// deliberately still a warning — a peer that connects and then stalls is worth
// seeing, and is what a slow-loris looks like.
func TestSMTPLogger_PeerHangupsAreDebugNotWarn(t *testing.T) {
	tests := []struct {
		name string
		msg  string
		want string
	}{
		{
			name: "readiness probe resetting the connection",
			msg:  "error handling 10.0.0.1:39680: read tcp 10.0.0.136:2525->10.0.0.1:39680: read: connection reset by peer",
			want: "DEBUG",
		},
		{
			name: "client closing cleanly without QUIT",
			msg:  "error handling 10.0.0.1:39680: EOF",
			want: "DEBUG",
		},
		{
			name: "listener already closed under a live connection",
			msg:  "error handling 1.2.3.4:5678: use of closed network connection",
			want: "DEBUG",
		},
		{
			name: "peer gone while we were writing",
			msg:  "error handling 1.2.3.4:5678: write tcp 10.0.0.1:2525->1.2.3.4:5678: write: broken pipe",
			want: "DEBUG",
		},
		{
			name: "idle timeout stays a warning",
			msg:  "error handling 1.2.3.4:5678: read tcp 10.0.0.1:2525->1.2.3.4:5678: i/o timeout",
			want: "WARN",
		},
		{
			name: "anything else stays a warning",
			msg:  "error handling 1.2.3.4:5678: malformed command sequence",
			want: "WARN",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var logs syncLogBuffer
			l := &smtpLogger{log: slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug}))}

			l.Printf("%s", tt.msg)

			out := logs.String()
			assert.Contains(t, out, "level="+tt.want, "wrong level for %q", tt.msg)
			assert.Contains(t, out, tt.msg, "the message text must survive unchanged")
		})
	}
}

// TestSMTPLogger_PrintlnIsClassifiedToo covers go-smtp's other Logger entry
// point, so a hangup reported through it is not left at warn.
func TestSMTPLogger_PrintlnIsClassifiedToo(t *testing.T) {
	var logs syncLogBuffer
	l := &smtpLogger{log: slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug}))}

	l.Println("error handling 10.0.0.1:39680: read: connection reset by peer")

	assert.Contains(t, logs.String(), "level=DEBUG")
}
