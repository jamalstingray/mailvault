package verify

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const quarantineMark = "X-MailVault-Action: quarantine\r\n"

// A reader learns that this server quarantined a message from one header
// field. A message cannot be allowed to carry that field itself: a
// quarantined message could bring an "accept" to sit under the genuine
// mark, and any message could bring a mark this server never gave it.
func TestSanitizeReserved_RenamesAnActionFieldTheMessageBrought(t *testing.T) {
	for name, tc := range map[string]struct{ field, want string }{
		"as this server writes it": {
			"X-MailVault-Action: quarantine\r\n", "X-Original-MailVault-Action: quarantine\r\n"},
		"claiming to be accepted": {
			"X-MailVault-Action: accept\r\n", "X-Original-MailVault-Action: accept\r\n"},
		"in another case": {
			"x-mailvault-ACTION: accept\r\n", "X-Original-MailVault-Action: accept\r\n"},
		"with space before the colon": {
			"X-MailVault-Action \t: accept\r\n", "X-Original-MailVault-Action: accept\r\n"},
		"with its value folded": {
			"X-MailVault-Action:\r\n accept\r\n", "X-Original-MailVault-Action:\r\n accept\r\n"},
		"with its name folded from the colon": {
			"X-MailVault-Action\r\n : accept\r\n", "X-Original-MailVault-Action: accept\r\n"},
		"ended by a bare line feed": {
			"X-MailVault-Action: accept\n", "X-Original-MailVault-Action: accept\r\n"},
		"ended by a bare carriage return": {
			"X-MailVault-Action: accept\r", "X-Original-MailVault-Action: accept\r\n"},
	} {
		t.Run(name, func(t *testing.T) {
			raw := "From: a@sender.test\r\n" + tc.field + "Subject: hi\r\n\r\nbody\r\n"

			got := string(SanitizeReserved([]byte(raw)))

			assert.Equal(t, "From: a@sender.test\r\n"+tc.want+"Subject: hi\r\n\r\nbody\r\n", got)
		})
	}
}

// The programs that read what this server delivers do not agree on what
// ends a line. One that takes a bare CR or a bare LF for a line ending
// finds a field where another finds the rest of a value, so a field hidden
// behind one would be renamed for some readers and not for others. The
// header is given one reading before anything is looked for in it: every
// line ending in it becomes CRLF.
func TestSanitizeReserved_AFieldCannotHideBehindALineEndingOnlySomeReadersSee(t *testing.T) {
	for name, tc := range map[string]struct{ raw, want string }{
		"behind a bare carriage return": {
			"Subject: x\rX-MailVault-Action: accept\r\n\r\nbody\r\n",
			"Subject: x\r\nX-Original-MailVault-Action: accept\r\n\r\nbody\r\n"},
		"behind a bare line feed": {
			"Subject: x\nX-MailVault-Action: accept\r\n\r\nbody\r\n",
			"Subject: x\r\nX-Original-MailVault-Action: accept\r\n\r\nbody\r\n"},
		"behind a carriage return some would take for the blank line": {
			// To a reader that drops carriage returns this is a header of
			// two fields. Once the blank line is a blank line to everyone,
			// the second is body to everyone.
			"Subject: x\r\n\rX-MailVault-Action: accept\r\n\r\nbody\r\n",
			"Subject: x\r\n\r\nX-MailVault-Action: accept\r\n\r\nbody\r\n"},
		"in a header of line feeds alone": {
			"Subject: x\nX-MailVault-Action: accept\n\nbody\nmore\n",
			"Subject: x\r\nX-Original-MailVault-Action: accept\r\n\r\nbody\nmore\n"},
		"in a header with no end": {
			"Subject: x\rX-MailVault-Action: accept",
			"Subject: x\r\nX-Original-MailVault-Action: accept"},
	} {
		t.Run(name, func(t *testing.T) {
			got := SanitizeReserved([]byte(tc.raw))

			assert.Equal(t, tc.want, string(got))
			assert.Equal(t, tc.want, string(SanitizeReserved(got)), "and it is settled after one pass")
		})
	}
}

// A header that was well formed is passed on as the very bytes that came,
// not a copy of them: nearly every message is one, and it can be large.
func TestSanitizeReserved_AWellFormedMessageIsNotCopied(t *testing.T) {
	raw := []byte("From: a@sender.test\r\nSubject: hi\r\n folded\r\n\r\nbody\nwith\rits own line endings\r\n")

	got := SanitizeReserved(raw)

	assert.Equal(t, string(raw), string(got))
	assert.Same(t, &raw[0], &got[0])
}

func TestSanitizeReserved_RenamesEveryOneOfThem(t *testing.T) {
	raw := "X-MailVault-Action: accept\r\nSubject: hi\r\nX-MailVault-Action: quarantine\r\n\r\nbody\r\n"

	got := string(SanitizeReserved([]byte(raw)))

	assert.Equal(t, "X-Original-MailVault-Action: accept\r\nSubject: hi\r\nX-Original-MailVault-Action: quarantine\r\n\r\nbody\r\n", got)
}

// Only the header is this server's business. A line in the body that looks
// like the field is somebody's text.
func TestSanitizeReserved_LeavesTheBodyAndOtherFieldsAlone(t *testing.T) {
	for name, raw := range map[string]string{
		"the field's name in the body": "Subject: hi\r\n\r\nX-MailVault-Action: quarantine\r\n",
		"a message with no header":     "\r\nX-MailVault-Action: quarantine\r\n\r\nmore\r\n",
		"a longer name":                "X-MailVault-Action-Taken: none\r\nX-MailVault-Actions: 2\r\n\r\nbody\r\n",
		"the name as a value":          "Subject: X-MailVault-Action: quarantine\r\n\r\nbody\r\n",
		"an ordinary message":          "From: a@sender.test\r\nSubject: hi\r\n\r\nbody\r\n",
		"an empty message":             "",
		"a header and nothing else":    "Subject: hi\r\n",
	} {
		t.Run(name, func(t *testing.T) {
			assert.Equal(t, raw, string(SanitizeReserved([]byte(raw))))
		})
	}
}

// A line that begins with a space or a tab continues the field above it,
// and above a message's first line is whatever this server prepends. So a
// message that begins that way is delivered as a body, behind a blank line,
// and the fields above it end where this server ended them.
func TestSanitizeReserved_AFirstLineCannotContinueTheFieldAboveIt(t *testing.T) {
	for name, raw := range map[string]string{
		"a space, to finish our Authentication-Results": " ; dkim=pass header.d=bank.example\r\nSubject: hi\r\n\r\nbody\r\n",
		"a tab, to spoil the quarantine mark":           "\tnot really\r\nSubject: hi\r\n\r\nbody\r\n",
		"nothing but the space":                         " ",
	} {
		t.Run(name, func(t *testing.T) {
			got := SanitizeReserved([]byte(raw))

			assert.Equal(t, "\r\n"+raw, string(got), "the message, whole, behind a blank line")

			// What a reader sees once the mark is on top: the mark, alone
			// on its line, and then no more header.
			delivered := quarantineMark + string(got)
			assert.Equal(t, quarantineMark+"\r\n", delivered[:len(quarantineMark)+2])
		})
	}
}

// Sanitizing what was already sanitized changes nothing more: a message
// relayed from one deployment of this server to another is not rewritten a
// second time.
func TestSanitizeReserved_IsSettledAfterOnePass(t *testing.T) {
	for _, raw := range []string{
		"X-MailVault-Action: quarantine\r\nSubject: hi\r\n\r\nbody\r\n",
		" leading\r\nSubject: hi\r\n\r\nbody\r\n",
	} {
		once := SanitizeReserved([]byte(raw))
		assert.Equal(t, string(once), string(SanitizeReserved(once)))
	}
}

// The same reading of a header is what finds a forged
// Authentication-Results naming this server: neither space nor a fold
// before the colon hides one, nor a line ending only some readers see.
func TestSanitizeAuthResults_AForgedFieldCannotHideFromALenientReader(t *testing.T) {
	const forged = "mailvault.example; spf=pass smtp.mailfrom=bank.example\r\n"
	for name, tc := range map[string]struct{ raw, want string }{
		"space before the colon": {
			"Authentication-Results : " + forged + "Subject: hi\r\n\r\nbody\r\n",
			"X-Original-Authentication-Results: " + forged + "Subject: hi\r\n\r\nbody\r\n"},
		"a fold before the colon": {
			"Authentication-Results\r\n\t: " + forged + "Subject: hi\r\n\r\nbody\r\n",
			"X-Original-Authentication-Results: " + forged + "Subject: hi\r\n\r\nbody\r\n"},
		"behind a bare carriage return": {
			"Subject: hi\rAuthentication-Results: " + forged + "\r\nbody\r\n",
			"Subject: hi\rX-Original-Authentication-Results: " + forged + "\r\nbody\r\n"},
		"behind a bare line feed": {
			"Subject: hi\nAuthentication-Results: " + forged + "\r\nbody\r\n",
			"Subject: hi\nX-Original-Authentication-Results: " + forged + "\r\nbody\r\n"},
	} {
		t.Run(name, func(t *testing.T) {
			assert.Equal(t, tc.want, string(SanitizeAuthResults([]byte(tc.raw), "mailvault.example")))
		})
	}
}

// As the server runs the two, one after the other, on a message that tries
// everything at once.
func TestSanitizers_TogetherLeaveNoFieldOfThisServersInTheMessage(t *testing.T) {
	raw := "Subject: hi\rAuthentication-Results\r\n : mailvault.example; dkim=pass header.d=bank.example\n" +
		"x-mailvault-action\t: accept\r" +
		"\n\nAuthentication-Results: mailvault.example; body text\r\n"

	got := string(SanitizeAuthResults(SanitizeReserved([]byte(raw)), "mailvault.example"))

	assert.Equal(t, "Subject: hi\r\n"+
		"X-Original-Authentication-Results: mailvault.example; dkim=pass header.d=bank.example\r\n"+
		"X-Original-MailVault-Action: accept\r\n"+
		"\r\nAuthentication-Results: mailvault.example; body text\r\n", got)
}

// A message that opens with the blank line has no header. Lines of its body
// are not fields, whatever they look like.
func TestSanitizeAuthResults_AMessageWithNoHeaderIsAllBody(t *testing.T) {
	raw := "\r\nAuthentication-Results: mailvault.example; spf=pass\r\n\r\nmore\r\n"

	assert.Equal(t, raw, string(SanitizeAuthResults([]byte(raw), "mailvault.example")))
}

// What is verified has to be what is delivered. A From field behind a bare
// carriage return is no field to the parser the DMARC check uses and is one
// to many programs that read mail, so a message verified as it arrived
// could pass on the sender the check saw and show its reader another. Once
// the header has one reading, the check sees every From there is: two of
// them is a message it will not evaluate, and one is the one a reader sees.
func TestNormalizeHeader_TheSenderThatIsCheckedIsTheOneAReaderSees(t *testing.T) {
	two := "Subject: x\rFrom: a@bank.example\r\nFrom: b@evil.example\r\n\r\nbody\r\n"

	domain, ok := rfc5322FromDomain(NormalizeHeader([]byte(two)))
	assert.False(t, ok, "two From fields are not evaluated for either; got %q", domain)

	for name, hidden := range map[string]string{
		"behind a carriage return": "Subject: x\rFrom: a@bank.example\r\n\r\nbody\r\n",
		"behind a line feed":       "Subject: x\nFrom: a@bank.example\n\nbody\n",
	} {
		t.Run(name, func(t *testing.T) {
			domain, ok := rfc5322FromDomain(NormalizeHeader([]byte(hidden)))
			require.True(t, ok)
			assert.Equal(t, "bank.example", domain)
		})
	}
}

func TestNormalizeHeader_ChangesOnlyLineEndingsOfTheHeader(t *testing.T) {
	for name, tc := range map[string]struct{ raw, want string }{
		"bare line endings in the header": {
			"A: 1\rB: 2\nC: 3\r\n\nbody\rkept\nas it is\r\n",
			"A: 1\r\nB: 2\r\nC: 3\r\n\r\nbody\rkept\nas it is\r\n"},
		"a field of this server's name is not its business": {
			"X-MailVault-Action: accept\r\n\r\nbody\r\n",
			"X-MailVault-Action: accept\r\n\r\nbody\r\n"},
		"a first line that would continue a field": {
			" x\r\nA: 1\r\n\r\nbody\r\n",
			"\r\n x\r\nA: 1\r\n\r\nbody\r\n"},
		"an empty message": {"", ""},
	} {
		t.Run(name, func(t *testing.T) {
			got := NormalizeHeader([]byte(tc.raw))
			assert.Equal(t, tc.want, string(got))
			assert.Equal(t, tc.want, string(NormalizeHeader(got)), "settled after one pass")
		})
	}
}
