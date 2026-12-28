package verify

import (
	"bytes"
	"strings"

	"github.com/emersion/go-msgauth/authres"
)

// AuthResultsHeader builds the complete Authentication-Results header line
// (RFC 8601) for a verified message: the header name, the value
// authres.Format produces from res, and the trailing CRLF — ready to
// prepend to the message as-is.
//
// identity is this deployment's authserv-id, the token RFC 8601 §2.2
// requires first in the header — typically this server's own hostname.
//
// The value is built exclusively through authres.Format, never by string
// concatenation: the library already knows RFC 8601's quoting
// rules for parameter values (see its formatValue/formatPvalue), and
// reimplementing that by hand is exactly how header-injection bugs get
// written.
func AuthResultsHeader(identity string, in Input, res Result) string {
	value := authres.Format(identity, authresResults(in, res))

	// authres.Format quotes a value that contains a control character —
	// its formatValue treats anything <= ' ' as needing quotes — but it
	// only escapes an embedded double quote inside that value, not CR or
	// LF themselves (see the library's own source). So a CR/LF that
	// reaches Format inside a quoted field comes back out still embedded,
	// verbatim, in the string Format returns. DMARCResult.FromDomain
	// (dmarc.go's rfc5322FromDomain) is the obvious one — parsed from the
	// message's own RFC5322.From header, the
	// most directly attacker-influenced string that reaches this
	// function — but the DKIM signing domain (the "d=" tag) is also
	// header-derived, so this guard is written to cover whatever Format
	// returns as a whole, not just the one field the property names.
	//
	// Stripping CR and LF here, after Format has already run and on its
	// complete return value, is deliberately not the same thing as trying
	// to pre-sanitize FromDomain (or any other individual field) before it
	// goes in: a single choke point downstream of every field guards the
	// header regardless of which field the bytes arrived on, and regardless
	// of whether a future field added to Result turns out to carry
	// attacker-influenced data too. Authentication-Results has no legitimate
	// use for an embedded CR or LF at all, so removing them can never
	// discard anything genuine.
	value = stripCRLF(value)

	return "Authentication-Results: " + value + "\r\n"
}

// stripCRLF removes every carriage return and line feed from s.
func stripCRLF(s string) string {
	if !strings.ContainsAny(s, "\r\n") {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		if r == '\r' || r == '\n' {
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}

// authResultsFieldName is the header field name SanitizeAuthResults looks
// for, matched case-insensitively per RFC 5322 §2.2 ("field names ... are
// case-insensitive").
const authResultsFieldName = "Authentication-Results"

// renamedAuthResultsFieldName is what a matching field is renamed to by
// SanitizeAuthResults. No parser assigns it any special meaning, which is
// the point: the forged content survives for inspection, but nothing
// downstream can mistake it for an authoritative verdict.
const renamedAuthResultsFieldName = "X-Original-Authentication-Results"

// SanitizeAuthResults renames every pre-existing Authentication-Results
// header in raw's header block whose authserv-id equals identity, to
// X-Original-Authentication-Results. Call it before prepending
// AuthResultsHeader's own value (app/smtpd/session.go does exactly that).
//
// RFC 8601 §5 places a receiver at the trust boundary — which this server
// is, since verification happens once, at SMTP ingest — under an obligation
// to remove or otherwise render harmless any instance of this header field
// already claiming to have been added by that same trust boundary, before
// adding its own. Left unenforced, a spammer can embed
//
//	Authentication-Results: <our-identity>; spf=pass smtp.mailfrom=paypal.com; dkim=pass header.d=paypal.com; dmarc=pass header.from=paypal.com
//
// and it is delivered right beside our genuine header, with no way for the
// client — the header's intended reader — to tell which of the two is ours.
// The authentication block of a delivery payload is built from the verdict
// itself and cannot be forged this way, but the header exists precisely so
// a client can read authentication state from the message itself, and that
// channel is forgeable unless this function runs.
//
// A header naming a *different* authserv-id is left completely untouched:
// it is another receiver's legitimate, informational header from earlier in
// the delivery chain, not a forgery of this deployment's verdict, and
// RFC 8601 places no obligation on us to touch it.
//
// Only the header block — everything up to the first blank line — is ever
// inspected; the body is never read. RFC 5322 §2.2.3 folded continuation
// lines (a physical line beginning with SPACE or TAB continues the previous
// field) are kept attached to the field they belong to, so a forged header
// folded across several lines is matched and renamed as one unit, not just
// its first line.
func SanitizeAuthResults(raw []byte, identity string) []byte {
	headerEnd := findHeaderEnd(raw)
	header := raw[:headerEnd]
	rest := raw[headerEnd:]

	var out bytes.Buffer
	out.Grow(len(header))
	for _, field := range splitHeaderFields(header) {
		out.Write(renameIfOwnAuthResults(field, identity))
	}

	// Nearly every message: no field claims this server's name, and the
	// message is returned as it is instead of as a second copy of it.
	if bytes.Equal(out.Bytes(), header) {
		return raw
	}
	return append(out.Bytes(), rest...)
}

// cutLine returns the first line of b, terminator included, and how long
// that terminator is: 0 when b ends without one.
//
// A line ends at CRLF, at a bare LF or at a bare CR. Only the first is a
// line ending in RFC 5322, but the readers of what this server delivers do
// not agree on the other two, and the SMTP server hands both through as
// they came. A field has to be found here wherever any of those readers
// would find one, so every one of the three ends a line.
func cutLine(b []byte) (line []byte, term int) {
	for i, c := range b {
		switch c {
		case '\n':
			return b[:i+1], 1
		case '\r':
			if i+1 < len(b) && b[i+1] == '\n' {
				return b[:i+2], 2
			}
			return b[:i+1], 1
		}
	}
	return b, 0
}

// findHeaderEnd returns the index in raw where the header block ends — the
// start of the blank line separating headers from the body, which is 0 for
// a message that opens with it. A message with no blank line at all
// (malformed, or truncated) is treated as all-header, no body, rather than
// scanning past a boundary that was never found.
func findHeaderEnd(raw []byte) int {
	for at := 0; at < len(raw); {
		line, term := cutLine(raw[at:])
		if term > 0 && len(line) == term {
			return at
		}
		at += len(line)
	}
	return len(raw)
}

// HeaderSize measures raw's header: its length in bytes, which is
// everything before the blank line that ends it, or all of raw when it has
// none, and the number of fields in it, a line that begins with a space or
// a tab being part of the field above. That is the header every check in
// this package reads, so it is what a limit on reading it has to measure.
// It is meant for what NormalizeHeader returned.
func HeaderSize(raw []byte) (size, fields int) {
	for size < len(raw) {
		line, term := cutLine(raw[size:])
		if term > 0 && len(line) == term {
			break
		}
		if line[0] != ' ' && line[0] != '\t' {
			fields++
		}
		size += len(line)
	}
	return size, fields
}

// splitHeaderFields splits header (everything before the blank line, line
// terminators included) into one []byte per field, each carrying every
// physical line — including folded continuations — that belongs to it,
// verbatim and in original byte order, so re-joining every returned slice
// reproduces header exactly.
func splitHeaderFields(header []byte) [][]byte {
	var fields [][]byte
	for len(header) > 0 {
		line, _ := cutLine(header)
		header = header[len(line):]
		if (line[0] == ' ' || line[0] == '\t') && len(fields) > 0 {
			fields[len(fields)-1] = append(fields[len(fields)-1], line...)
		} else {
			fields = append(fields, append([]byte(nil), line...))
		}
	}
	return fields
}

// renameIfOwnAuthResults returns field unchanged unless it is an
// Authentication-Results field whose authserv-id equals identity, in which
// case its field name is replaced with renamedAuthResultsFieldName and
// everything from the colon onward — value, folding, terminators — is kept
// byte-for-byte.
func renameIfOwnAuthResults(field []byte, identity string) []byte {
	colon, ok := fieldNamed(field, authResultsFieldName)
	if !ok {
		return field
	}

	// Unfold (RFC 5322 §2.2.3: delete the CRLF that introduced each fold,
	// keeping the WSP that followed it) before parsing, so authres.Parse —
	// and the fallback below — see one logical line instead of the wire's
	// folded, multi-line form.
	value := unfoldCRLF(field[colon+1:])

	id, _, err := authres.Parse(value)
	if err != nil {
		// authres.Parse is strict about the full grammar; a forged header
		// crafted specifically to trip it up (or simply malformed) must not
		// get a pass just because the library gave up on it. The authserv-id
		// is always the first token, up to the first ';' or whitespace —
		// true of our own generator's output (AuthResultsHeader/
		// authres.Format never quotes identity) and a reasonable minimum
		// reading of anything claiming to be this header — so that much is
		// still checked even when the rest doesn't parse.
		id = leadingToken(value)
	}
	// RFC 8601 §2.2: authserv-id is a "value", which RFC 2045 §5.1 defines
	// as token / quoted-string. authres.Parse accepts a quoted authserv-id
	// and returns it WITH its delimiters still attached — so a forged
	// `Authentication-Results: "our.identity"; spf=pass ...` compares
	// unequal to `our.identity` and survives untouched, sitting beside the
	// genuine header we are about to prepend while any RFC-conforming
	// client dequotes it and reads both as ours. Unquote before comparing.
	if !strings.EqualFold(unquoteAuthservID(id), identity) {
		return field
	}

	renamed := make([]byte, 0, len(renamedAuthResultsFieldName)+len(field)-colon)
	renamed = append(renamed, renamedAuthResultsFieldName...)
	renamed = append(renamed, field[colon:]...)
	return renamed
}

// unfoldCRLF deletes every CR and LF in b, leaving surrounding whitespace —
// the WSP that always follows a fold — untouched.
func unfoldCRLF(b []byte) string {
	out := make([]byte, 0, len(b))
	for _, c := range b {
		if c == '\r' || c == '\n' {
			continue
		}
		out = append(out, c)
	}
	return string(out)
}

// leadingToken returns the first whitespace/semicolon-delimited token of s,
// trimmed of surrounding whitespace — renameIfOwnAuthResults's fallback
// authserv-id extraction for a value authres.Parse would not accept.
func leadingToken(s string) string {
	s = strings.TrimSpace(s)
	// A quoted-string authserv-id needs no special delimiting here. Its
	// delimiters are quotes, but a quoted-pair can only escape an octet,
	// never remove one — so whenever the quoted content could equal our
	// identity (a hostname, with no space, tab or ';' in it), the first
	// delimiter this loop can find already lies past the closing quote,
	// and the whole quoted-string is returned intact for
	// unquoteAuthservID to strip. Special-casing quotes here was written,
	// mutation-tested, and found to change no outcome.
	end := len(s)
	for i, r := range s {
		if r == ' ' || r == '\t' || r == ';' {
			end = i
			break
		}
	}
	return s[:end]
}

// unquoteAuthservID strips RFC 5322 quoted-string delimiters from an
// authserv-id and resolves its quoted-pairs, returning a bare token
// unchanged. An unterminated quoted-string is unquoted anyway: this value
// is only ever compared against our own identity to decide whether to
// RENAME a header we did not write, so erring toward matching costs a
// forged header its misleading name, while erring toward not matching
// leaves the forgery in place — which is the whole failure this exists to
// prevent. It is never used to match another receiver's identity, so a
// permissive read cannot cause us to rewrite someone else's header.
func unquoteAuthservID(s string) string {
	if !strings.HasPrefix(s, `"`) {
		return s
	}
	var b strings.Builder
	b.Grow(len(s) - 1)
	for i := 1; i < len(s); i++ {
		switch s[i] {
		case '\\':
			if i+1 < len(s) {
				i++
				b.WriteByte(s[i])
			}
		case '"':
			return b.String()
		default:
			b.WriteByte(s[i])
		}
	}
	return b.String()
}

// authresResults turns a Result into the list authres.Format expects.
//
// A disabled or StatusNone check is omitted entirely rather than reported
// with an explicit "none" — CheckSPF, CheckDKIM and CheckDMARC
// all return StatusNone for both "disabled" and "ran and found nothing",
// and the header has no way to tell those apart, so it doesn't try; either
// way there is nothing meaningful to assert about that method having run.
// DKIM is the one exception to "one entry per check": it contributes one
// authres.DKIMResult per signature actually verified, because
// DMARC alignment (and an operator reading the header) cares which
// signature(s) passed, not just whether DKIM as a whole did. When
// res.DKIM.Signatures is empty AND res.DKIM.Status == StatusNone (no
// DKIM-Signature header was present, or the check is disabled), nothing is
// added — the same omission every other check gets. But dkim.go has one
// more reachable path with zero Signatures: its structural-read-failure
// branch (VerifyWithOptions returning a bare error before any Verification
// was produced) reports Status: StatusTempError with Signatures empty — see
// dkim.go's own comment calling this "practically unreachable" given
// in.Raw is always an in-memory byte slice, but it is real code, not dead
// code, so it cannot be treated as impossible here. Keying the omission
// purely off len(Signatures) would silently drop that non-None outcome from
// the header entirely; the fallback branch below reports it as a single
// entry with no signing domain instead, the honest representation of "DKIM
// ran and could not produce a signature-level result" rather than either
// inventing a domain or discarding the outcome.
//
// DNSBL is deliberately never represented: RFC 8601's method registry has
// no "dnsbl" entry — this header names sender-authentication methods, and a
// blocklist lookup isn't one. DNSBL's verdict shows in the action taken and
// in the SMTP reply, not invented into a standardised header a downstream
// MTA parses.
//
// If every check above is disabled or StatusNone (and DKIM carries no
// signatures), this returns an empty slice — not a special-cased nil vs.
// empty distinction the caller has to know about. authres.Format itself
// turns that into the identity-only "identity; none" form (see its own
// source: `if len(results) == 0 { return identity + "; none" }`), which is
// what keeps the header from ever being emitted empty; nothing in this
// function needs to special-case that itself.
func authresResults(in Input, res Result) []authres.Result {
	var out []authres.Result

	if res.SPF.Status != StatusNone {
		out = append(out, &authres.SPFResult{
			Value: resultValue(res.SPF.Status),
			From:  in.MailFrom,
			Helo:  in.HeloDomain,
		})
	}

	switch {
	case len(res.DKIM.Signatures) > 0:
		for _, sig := range res.DKIM.Signatures {
			out = append(out, &authres.DKIMResult{
				Value: resultValue(sig.Status),
				// go-msgauth/dkim doesn't expose the selector, only "d="
				// (the signing domain) — see DKIMSignature's own doc
				// comment in types.go. There is no Identifier ("i=") to
				// report either; leaving it zero-valued is honest about
				// what was actually checked, rather than inventing one.
				Domain: sig.Domain,
			})
		}
	case res.DKIM.Status != StatusNone:
		// dkim.go's structural-read-failure path (see this function's doc
		// comment) — reachable in principle, has no per-signature detail to
		// report, but must not be silently dropped just because there's no
		// domain to attach it to.
		out = append(out, &authres.DKIMResult{Value: resultValue(res.DKIM.Status)})
	}

	if res.DMARC.Status != StatusNone {
		out = append(out, &authres.DMARCResult{
			Value: resultValue(res.DMARC.Status),
			From:  res.DMARC.FromDomain,
		})
	}

	return out
}

// resultValue maps a Status to authres.ResultValue.
//
// Every Status constant already spells the RFC 7208 §8 / RFC 8601 name it
// represents (see types.go), and authres.ResultValue's constants use the
// identical strings, so this could be a bare type conversion. It is written
// as an explicit switch instead, matching spf.go's spfStatus: a Status this
// function doesn't recognise — the vocabularies drifting apart in some
// future change, say — fails safe to ResultTempError rather than being cast
// straight through and printed verbatim into a header a downstream client
// might trust at face value.
func resultValue(s Status) authres.ResultValue {
	switch s {
	case StatusNone:
		return authres.ResultNone
	case StatusNeutral:
		return authres.ResultNeutral
	case StatusPass:
		return authres.ResultPass
	case StatusFail:
		return authres.ResultFail
	case StatusSoftFail:
		return authres.ResultSoftFail
	case StatusPolicy:
		return authres.ResultPolicy
	case StatusTempError:
		return authres.ResultTempError
	case StatusPermError:
		return authres.ResultPermError
	default:
		return authres.ResultTempError
	}
}
