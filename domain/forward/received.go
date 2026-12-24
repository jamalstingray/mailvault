package forward

import (
	"bytes"
	"fmt"
	"strings"
	"time"
)

// receivedPrefix is the field name countReceived matches, case-insensitively.
var receivedPrefix = []byte("received:")

// countReceived counts Received: fields in the header section only. It stops
// at the first blank line (CRLF CRLF or LF LF), and a line starting with
// whitespace is a folded continuation, not a new field.
func countReceived(raw []byte) int {
	count, _ := countReceivedScanned(raw)
	return count
}

// countReceivedScanned is countReceived plus the number of bytes it read.
//
// The byte count exists for the test that pins the scan's bound; nothing in
// production uses it. That bound is the point of this function's shape: the
// loop guard runs on every message before anything else, against a body that
// may be SMTP_MAX_MESSAGE_BYTES (25 MB by default), and only the header
// section can hold a Received: field. So this walks raw in place with
// bytes.IndexByte and stops at the blank line — no string(raw) conversion
// (which copied the entire message, body included, on every delivery) and no
// strings.Split (which allocated a slice header per line on top of it).
func countReceivedScanned(raw []byte) (count, scanned int) {
	for scanned < len(raw) {
		rest := raw[scanned:]

		line := rest
		advance := len(rest)
		if i := bytes.IndexByte(rest, '\n'); i >= 0 {
			line = rest[:i]
			advance = i + 1
		}
		line = bytes.TrimSuffix(line, []byte("\r"))
		scanned += advance

		if len(line) == 0 {
			break // blank line: end of the header section
		}
		if line[0] == ' ' || line[0] == '\t' {
			continue // folded continuation of the previous field
		}
		if len(line) >= len(receivedPrefix) && bytes.EqualFold(line[:len(receivedPrefix)], receivedPrefix) {
			count++
		}
	}
	return count, scanned
}

// sanitizeToken makes a peer-supplied string safe to embed in a header:
// printable ASCII only (0x21-0x7E), everything else dropped; "unknown" if
// nothing survives.
func sanitizeToken(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= 0x21 && c <= 0x7E {
			b.WriteByte(c)
		}
	}
	if b.Len() == 0 {
		return "unknown"
	}
	return b.String()
}

// receivedHeader builds the RFC 5321 §4.4 trace line, CRLF-terminated:
//
//	Received: from <helo> (<ip>) by <hostname> (MailVault) with ESMTP[ for <rcpt>]; <RFC1123Z date>
//
// "for" is present only when len(routes) == 1. ip is "unknown" when nil.
//
// helo and ip both come from the peer (EHLO/HELO argument and TCP source
// address) and are sanitized before they are embedded: a peer-supplied CR/LF
// must never be able to start a new header line in the relayed message.
func receivedHeader(hostname string, env Envelope, routes []Route, now time.Time) string {
	helo := sanitizeToken(env.HeloDomain)

	ip := "unknown"
	if env.RemoteIP != nil {
		ip = sanitizeToken(env.RemoteIP.String())
	}

	forClause := ""
	if len(routes) == 1 {
		forClause = " for " + sanitizeToken(routes[0].Recipient)
	}

	return fmt.Sprintf("Received: from %s (%s) by %s (MailVault) with ESMTP%s; %s\r\n",
		helo, ip, sanitizeToken(hostname), forClause, now.UTC().Format(time.RFC1123Z))
}
