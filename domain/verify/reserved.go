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
// anything is prepended, and does two things.
//
// It renames every X-MailVault-Action field the message arrived with to
// X-Original-MailVault-Action. That field is how a reader learns that this
// server quarantined a message, so a message must not be able to say it
// about itself, in either direction: a field put there by a sender would
// otherwise sit under the genuine one, or stand where the genuine one is
// absent, with nothing to tell the two apart but their place. It is the
// same duty SanitizeAuthResults does for Authentication-Results, without
// the question of whose it is: no other server writes this field. The name
// is matched as RFC 5322 reads one, whatever its case and with or without
// space before the colon, and a folded field is renamed whole.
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
// Only the header block is read. A sender whose DKIM signature covers a
// field renamed here will no longer verify by that signature downstream;
// this server's own verdict was reached before, on the message as it came.
func SanitizeReserved(raw []byte) []byte {
	if len(raw) > 0 && (raw[0] == ' ' || raw[0] == '\t') {
		out := make([]byte, 0, len(raw)+2)
		out = append(out, '\r', '\n')
		return append(out, raw...)
	}

	headerEnd := findHeaderEnd(raw)
	header, rest := raw[:headerEnd], raw[headerEnd:]

	var out bytes.Buffer
	out.Grow(len(raw) + len(renamedActionFieldName))
	for _, field := range splitHeaderFields(header) {
		if colon, ok := fieldNamed(field, actionFieldName); ok {
			out.WriteString(renamedActionFieldName)
			field = field[colon:]
		}
		out.Write(field)
	}
	out.Write(rest)
	return out.Bytes()
}

// fieldNamed reports whether field is the header field called name, and
// where its colon is. Names are compared without regard to case, and space
// between the name and the colon is allowed: RFC 5322 §4.5.1 keeps that
// obsolete form readable, and parsers do read it.
func fieldNamed(field []byte, name string) (colon int, ok bool) {
	colon = bytes.IndexByte(field, ':')
	if colon < 0 {
		return 0, false
	}
	return colon, bytes.EqualFold(bytes.TrimRight(field[:colon], " \t"), []byte(name))
}
