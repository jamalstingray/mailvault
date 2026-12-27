package verify

import "bytes"

// actionFieldName is the header field this server marks a quarantined
// message with (see ActionQuarantine): on the copy it relays, and at the top
// of a raw endpoint payload. The name is this server's alone.
const actionFieldName = "X-MailVault-Action"

// renamedActionFieldName is what a field of that name is renamed to when it
// arrives in a message. As with renamedAuthResultsFieldName, nothing reads
// it, which is the point.
const renamedActionFieldName = "X-Original-MailVault-Action"

// SanitizeReserved makes a received message safe to put this server's own
// header fields above. It runs on every message, verified or not, before
// anything is prepended and before SanitizeAuthResults, and does three
// things.
//
// It gives the header one reading. A header's lines end in CRLF, but a
// message can arrive with a bare CR or a bare LF in it, and the programs
// that read what this server delivers differ on whether those end a line:
// "Subject: x\rX-MailVault-Action: accept" is one field to some and two to
// others. A field that only some readers see cannot be dealt with for all
// of them, so every line ending of the header, and of the blank line after
// it, is made CRLF. After that a field is a field to everyone. The body is
// not touched, and a header that was well formed comes out byte for byte.
//
// It renames every X-MailVault-Action field the message arrived with to
// X-Original-MailVault-Action. That field is how a reader learns that this
// server quarantined a message, so a message must not be able to say it
// about itself, in either direction: a field put there by a sender would
// otherwise sit under the genuine one, or stand where the genuine one is
// absent, with nothing to tell the two apart but their place. It is the
// same duty SanitizeAuthResults does for Authentication-Results, without
// the question of whose it is: no other server writes this field. The name
// is matched as a lenient reader would match it (see fieldNamed), and a
// folded field is renamed whole.
//
// And it stops the message's first line from being read as part of this
// server's last field. A line that begins with a space or a tab continues
// the field above it (RFC 5322 §2.2.3), and above the first line of a
// message is whatever this server prepends: a message that began with
// " ; dkim=pass header.d=bank.example" would finish this server's
// Authentication-Results for it, and one that began with " x" would turn
// "X-MailVault-Action: quarantine" into a value no reader is looking for. A
// message that starts that way has no header of its own to speak of, so it
// is delivered as what it is, a body: a blank line is put before it.
//
// A sender whose DKIM signature covers a field changed here will no longer
// verify by that signature downstream; this server's own verdict was
// reached before, on the message as it came.
func SanitizeReserved(raw []byte) []byte {
	if len(raw) > 0 && (raw[0] == ' ' || raw[0] == '\t') {
		out := make([]byte, 0, len(raw)+2)
		out = append(out, '\r', '\n')
		return append(out, raw...)
	}

	headerEnd := findHeaderEnd(raw)
	header, rest := raw[:headerEnd], raw[headerEnd:]

	var out bytes.Buffer
	out.Grow(len(header) + len(renamedActionFieldName))
	for _, field := range splitHeaderFields(header) {
		if colon, ok := fieldNamed(field, actionFieldName); ok {
			out.WriteString(renamedActionFieldName)
			field = field[colon:]
		}
		writeLinesCRLF(&out, field)
	}
	// rest opens with the blank line, when the message has one.
	blank, term := cutLine(rest)
	if term > 0 && len(blank) == term {
		out.WriteString("\r\n")
		rest = rest[term:]
	}

	// Nearly every message: nothing to change, and no second copy of it.
	if bytes.Equal(out.Bytes(), raw[:len(raw)-len(rest)]) {
		return raw
	}
	return append(out.Bytes(), rest...)
}

// writeLinesCRLF writes b to out with each of its line endings as CRLF. A
// last line that has no ending is written without one.
func writeLinesCRLF(out *bytes.Buffer, b []byte) {
	for len(b) > 0 {
		line, term := cutLine(b)
		b = b[len(line):]
		out.Write(line[:len(line)-term])
		if term > 0 {
			out.WriteString("\r\n")
		}
	}
}

// fieldNamed reports whether field is the header field called name, and
// where its colon is. Names are compared without regard to case. Space
// between the name and the colon is allowed, and so is a fold there:
// RFC 5322 §4.5.1 keeps the first readable as an obsolete form, some
// readers unfold a field before they look for its name, and a name has to
// be recognised here by whatever any of them would recognise it by.
func fieldNamed(field []byte, name string) (colon int, ok bool) {
	colon = bytes.IndexByte(field, ':')
	if colon < 0 {
		return 0, false
	}
	return colon, bytes.EqualFold(bytes.TrimRight(field[:colon], " \t\r\n"), []byte(name))
}
