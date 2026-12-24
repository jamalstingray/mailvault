package forward

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestCountReceivedStopsAtTheBlankLine(t *testing.T) {
	raw := []byte("Received: a\r\nreceived: b\r\n\tcontinued\r\nSubject: x\r\n\r\nReceived: not a header\r\n")
	assert.Equal(t, 2, countReceived(raw))
}

func TestCountReceivedHandlesBareLF(t *testing.T) {
	raw := []byte("Received: a\nReceived: b\n\nReceived: body\n")
	assert.Equal(t, 2, countReceived(raw))
}

// TestCountReceivedStopsScanningAtTheBlankLine pins the cost, not just the
// answer: the loop guard runs on every message before anything else, and
// SMTP_MAX_MESSAGE_BYTES defaults to 25 MB, so a scan proportional to the
// whole message — never mind a copy of it — is per-message work the guard has
// no reason to do. Only the header section can contain a Received: field.
func TestCountReceivedStopsScanningAtTheBlankLine(t *testing.T) {
	headers := "Received: a\r\nReceived: b\r\nSubject: x\r\n\r\n"
	body := strings.Repeat("Received: not a header, this is body text\r\n", 1<<20/42)
	raw := []byte(headers + body)
	require.Greater(t, len(raw), 1<<20, "the body must actually be over a MiB")

	count, scanned := countReceivedScanned(raw)

	assert.Equal(t, 2, count)
	assert.Equal(t, len(headers), scanned,
		"the scan must stop at the blank line, never walk into the body")
}

func TestSanitizeTokenStripsControlAndNonASCII(t *testing.T) {
	assert.Equal(t, "evilX-Injected:yes", sanitizeToken("evil\r\nX-Injected: yes"))
	assert.Equal(t, "unknown", sanitizeToken(""))
	assert.Equal(t, "unknown", sanitizeToken("\x00\x01"))
}
