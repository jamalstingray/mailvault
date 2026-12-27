package verify

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
)

const quarantineMark = "X-MailVault-Action: quarantine\r\n"

// A reader learns that this server quarantined a message from one header
// field. A message cannot be allowed to carry that field itself: a
// quarantined message could bring an "accept" to sit under the genuine
// mark, and any message could bring a mark this server never gave it.
func TestSanitizeReserved_RenamesAnActionFieldTheMessageBrought(t *testing.T) {
	for name, field := range map[string]string{
		"as this server writes it":    "X-MailVault-Action: quarantine\r\n",
		"claiming to be accepted":     "X-MailVault-Action: accept\r\n",
		"in another case":             "x-mailvault-ACTION: accept\r\n",
		"with space before the colon": "X-MailVault-Action \t: accept\r\n",
		"folded":                      "X-MailVault-Action:\r\n accept\r\n",
		"with a bare line feed":       "X-MailVault-Action: accept\n",
	} {
		t.Run(name, func(t *testing.T) {
			raw := "From: a@sender.test\r\n" + field + "Subject: hi\r\n\r\nbody\r\n"

			got := string(SanitizeReserved([]byte(raw)))

			value := field[strings.IndexByte(field, ':'):]
			assert.Equal(t, "From: a@sender.test\r\nX-Original-MailVault-Action"+value+"Subject: hi\r\n\r\nbody\r\n", got,
				"renamed whole, with everything from the colon on as it came")
		})
	}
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

// The same reading of a field's name is what finds a forged
// Authentication-Results: space before the colon does not hide one.
func TestSanitizeAuthResults_SpaceBeforeTheColonDoesNotHideAForgedField(t *testing.T) {
	raw := "Authentication-Results : mailvault.example; spf=pass smtp.mailfrom=bank.example\r\nSubject: hi\r\n\r\nbody\r\n"

	got := string(SanitizeAuthResults([]byte(raw), "mailvault.example"))

	assert.Equal(t, "X-Original-Authentication-Results: mailvault.example; spf=pass smtp.mailfrom=bank.example\r\nSubject: hi\r\n\r\nbody\r\n", got)
}

// A message that opens with the blank line has no header. Lines of its body
// are not fields, whatever they look like.
func TestSanitizeAuthResults_AMessageWithNoHeaderIsAllBody(t *testing.T) {
	raw := "\r\nAuthentication-Results: mailvault.example; spf=pass\r\n\r\nmore\r\n"

	assert.Equal(t, raw, string(SanitizeAuthResults([]byte(raw), "mailvault.example")))
}
