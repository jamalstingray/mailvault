package hookpayload_test

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/mailvault/mailvault/internal/hookpayload"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const simpleMessage = "From: Alice <alice@sender.test>\r\n" +
	"To: hi@example.com\r\n" +
	"Subject: =?utf-8?q?caf=C3=A9?=\r\n" +
	"Message-ID: <abc@sender.test>\r\n" +
	"Date: Mon, 01 Sep 2026 10:00:00 +0000\r\n" +
	"Content-Type: text/plain; charset=utf-8\r\n" +
	"\r\n" +
	"hello body\r\n"

const multipartMessage = "From: alice@sender.test\r\n" +
	"To: hi@example.com\r\n" +
	"Subject: with attachment\r\n" +
	"MIME-Version: 1.0\r\n" +
	"Content-Type: multipart/mixed; boundary=BOUND\r\n" +
	"\r\n" +
	"--BOUND\r\n" +
	"Content-Type: text/plain; charset=utf-8\r\n" +
	"\r\n" +
	"the text part\r\n" +
	"--BOUND\r\n" +
	"Content-Type: text/html; charset=utf-8\r\n" +
	"\r\n" +
	"<p>the html part</p>\r\n" +
	"--BOUND\r\n" +
	"Content-Type: application/pdf\r\n" +
	"Content-Disposition: attachment; filename=\"report.pdf\"\r\n" +
	"Content-Transfer-Encoding: base64\r\n" +
	"\r\n" +
	"JVBERi0xLjQK\r\n" +
	"--BOUND--\r\n"

func testInput(raw string) hookpayload.Input {
	return hookpayload.Input{
		DeliveryID:        "11111111-1111-1111-1111-111111111111",
		Recipient:         "hi@example.com",
		ReceivedAt:        time.Unix(1_800_000_000, 0).UTC(),
		MailFrom:          "bounce@sender.test",
		HeloDomain:        "mail.sender.test",
		RemoteIP:          "198.51.100.7",
		AuthResultsHeader: "Authentication-Results: mx.mailvault.sh; spf=pass\r\n",
		Auth: hookpayload.Authentication{
			Action: "accept",
			SPF:    hookpayload.SPF{Result: "pass", Domain: "sender.test"},
			DKIM:   hookpayload.DKIM{Result: "pass", Domain: "sender.test", Selector: "s1"},
			DMARC:  hookpayload.DMARC{Result: "pass", Policy: "reject", Aligned: true},
		},
		Raw: []byte(raw),
	}
}

func TestBuild_RawIsTheMessagePlusExactlyOneHeader(t *testing.T) {
	in := testInput(simpleMessage)

	body, ct, err := hookpayload.Build(hookpayload.FormatRaw, in)
	require.NoError(t, err)
	assert.Equal(t, "message/rfc822", ct)

	want := in.AuthResultsHeader + simpleMessage
	assert.Equal(t, want, string(body))

	// No Received: line is added. We are not relaying to an MTA, and a
	// Received: field recording a hop to an HTTP endpoint would be a lie in
	// a header that exists to be trusted.
	assert.NotContains(t, string(body), "Received:")
}

// A quarantined message is delivered like any other, with a mark for the
// receiver to act on. In the raw format that mark is a header field of its
// own, the one a relayed copy carries, placed under Authentication-Results
// and above the message. The message's own bytes are untouched, so the
// sender's DKIM signature still verifies over them.
func TestBuild_RawMarksAQuarantinedMessage(t *testing.T) {
	in := testInput(simpleMessage)
	in.Auth.Action = hookpayload.ActionQuarantine

	body, ct, err := hookpayload.Build(hookpayload.FormatRaw, in)
	require.NoError(t, err)
	assert.Equal(t, "message/rfc822", ct)
	assert.Equal(t, in.AuthResultsHeader+"X-MailVault-Action: quarantine\r\n"+simpleMessage, string(body))

	// With no verifier's header to go under, the mark is the first line.
	in.AuthResultsHeader = ""
	body, _, err = hookpayload.Build(hookpayload.FormatRaw, in)
	require.NoError(t, err)
	assert.Equal(t, "X-MailVault-Action: quarantine\r\n"+simpleMessage, string(body))
}

// Only a quarantine is marked. Every other conclusion leaves the raw
// payload as the message under its one header, as it has always been.
func TestBuild_RawAddsNoMarkToAMessageThatWasNotQuarantined(t *testing.T) {
	for _, action := range []string{"accept", "", "reject", "tempfail"} {
		in := testInput(simpleMessage)
		in.Auth.Action = action

		body, _, err := hookpayload.Build(hookpayload.FormatRaw, in)
		require.NoError(t, err)
		assert.Equal(t, in.AuthResultsHeader+simpleMessage, string(body), "action %q", action)
	}
}

func TestBuild_RawWithNoAuthHeaderIsByteIdentical(t *testing.T) {
	in := testInput(simpleMessage)
	in.AuthResultsHeader = ""

	body, _, err := hookpayload.Build(hookpayload.FormatRaw, in)
	require.NoError(t, err)
	assert.Equal(t, simpleMessage, string(body))
}

func TestBuild_JSONCarriesTheWholeEnvelope(t *testing.T) {
	body, ct, err := hookpayload.Build(hookpayload.FormatJSON, testInput(simpleMessage))
	require.NoError(t, err)
	assert.Equal(t, "application/json", ct)

	var got map[string]any
	require.NoError(t, json.Unmarshal(body, &got))

	assert.Equal(t, "hi@example.com", got["recipient"])
	assert.Equal(t, "11111111-1111-1111-1111-111111111111", got["delivery_id"])

	env := got["envelope"].(map[string]any)
	assert.Equal(t, "bounce@sender.test", env["mail_from"])
	assert.Equal(t, "198.51.100.7", env["remote_ip"])

	msg := got["message"].(map[string]any)
	// RFC 2047 encoded words are decoded, or every non-ASCII subject reaches
	// the customer as mojibake.
	assert.Equal(t, "café", msg["subject"])
	assert.Equal(t, "<abc@sender.test>", msg["message_id"])
	assert.Equal(t, "hello body\r\n", msg["text_body"])

	from := msg["from"].([]any)
	require.Len(t, from, 1)
	assert.Equal(t, "alice@sender.test", from[0].(map[string]any)["address"])
	assert.Equal(t, "Alice", from[0].(map[string]any)["name"])

	auth := got["authentication"].(map[string]any)
	assert.Equal(t, "accept", auth["action"])
	assert.Equal(t, "pass", auth["dkim"].(map[string]any)["result"])
	assert.Equal(t, true, auth["dmarc"].(map[string]any)["aligned"])
}

func TestBuild_JSONSplitsMultipartIntoTextHTMLAndAttachments(t *testing.T) {
	body, _, err := hookpayload.Build(hookpayload.FormatJSON, testInput(multipartMessage))
	require.NoError(t, err)

	var got map[string]any
	require.NoError(t, json.Unmarshal(body, &got))
	msg := got["message"].(map[string]any)

	assert.Contains(t, msg["text_body"], "the text part")
	assert.Contains(t, msg["html_body"], "<p>the html part</p>")

	atts := msg["attachments"].([]any)
	require.Len(t, atts, 1)
	a := atts[0].(map[string]any)
	assert.Equal(t, "report.pdf", a["filename"])
	assert.Equal(t, "application/pdf", a["content_type"])
	// Content is re-encoded base64 of the DECODED bytes: "%PDF-1.4\n".
	assert.Equal(t, "JVBERi0xLjQK", a["content"])
	assert.Equal(t, float64(9), a["size"])
}

func TestBuild_JSONNeverLeavesTheBodyOutsideTheObject(t *testing.T) {
	// The failure this guards against: shipping subject, sender and
	// recipient in a plaintext envelope around an encrypted body. Here the
	// whole object is one blob, so the test simply asserts the object is
	// self-contained and nothing is emitted beside it.
	body, _, err := hookpayload.Build(hookpayload.FormatJSON, testInput(simpleMessage))
	require.NoError(t, err)
	assert.True(t, json.Valid(body))
	assert.Equal(t, byte('{'), body[0])
	assert.Equal(t, byte('}'), body[len(body)-1])
}

func TestBuild_RejectsAnUnknownFormat(t *testing.T) {
	_, _, err := hookpayload.Build("xml", testInput(simpleMessage))
	assert.Error(t, err)
}

func TestBuild_JSONSurvivesAnUnparseableMessage(t *testing.T) {
	// A message with no header/body separator at all. Delivery must still
	// happen — dropping mail because a sender is sloppy is worse than
	// delivering it with empty parsed fields.
	in := testInput("this is not a mime message at all")
	body, _, err := hookpayload.Build(hookpayload.FormatJSON, in)
	require.NoError(t, err)

	var got map[string]any
	require.NoError(t, json.Unmarshal(body, &got))
	msg := got["message"].(map[string]any)
	assert.Equal(t, "", msg["subject"])
	assert.Equal(t, "hi@example.com", got["recipient"])
}

func TestIdempotencyKey_IsStableAcrossIdenticalDeliveries(t *testing.T) {
	a := hookpayload.IdempotencyKey("hi@example.com", []byte(simpleMessage))
	b := hookpayload.IdempotencyKey("hi@example.com", []byte(simpleMessage))
	assert.Equal(t, a, b)
	assert.Len(t, a, 64, "hex sha-256")
}

func TestIdempotencyKey_DiffersByRecipientAndByMessage(t *testing.T) {
	base := hookpayload.IdempotencyKey("hi@example.com", []byte(simpleMessage))
	assert.NotEqual(t, base, hookpayload.IdempotencyKey("other@example.com", []byte(simpleMessage)))
	assert.NotEqual(t, base, hookpayload.IdempotencyKey("hi@example.com", []byte(strings.ToUpper(simpleMessage))))
}

// alternativeMessage is a multipart/alternative carrying two text/plain
// renditions. RFC 2046 §5.1.4: the parts appear in increasing order of
// preference, so the LAST one is what the sender wants shown.
const alternativeMessage = "From: alice@sender.test\r\n" +
	"To: hi@example.com\r\n" +
	"Subject: alternative\r\n" +
	"MIME-Version: 1.0\r\n" +
	"Content-Type: multipart/alternative; boundary=ALT\r\n" +
	"\r\n" +
	"--ALT\r\n" +
	"Content-Type: text/plain; charset=utf-8\r\n" +
	"\r\n" +
	"the fallback rendition\r\n" +
	"--ALT\r\n" +
	"Content-Type: text/plain; charset=utf-8\r\n" +
	"\r\n" +
	"the preferred rendition\r\n" +
	"--ALT--\r\n"

// mixedTwoTextPartsMessage is the shape a forwarded or quoted message takes:
// a multipart/mixed whose parts are separate pieces of the message, not
// competing renditions of one. The first text part is the body.
const mixedTwoTextPartsMessage = "From: alice@sender.test\r\n" +
	"To: hi@example.com\r\n" +
	"Subject: forwarded\r\n" +
	"MIME-Version: 1.0\r\n" +
	"Content-Type: multipart/mixed; boundary=MIX\r\n" +
	"\r\n" +
	"--MIX\r\n" +
	"Content-Type: text/plain; charset=utf-8\r\n" +
	"\r\n" +
	"the original body\r\n" +
	"--MIX\r\n" +
	"Content-Type: text/plain; charset=utf-8\r\n" +
	"\r\n" +
	"a quoted forward\r\n" +
	"--MIX--\r\n"

func textBodyOf(t *testing.T, raw string) string {
	t.Helper()
	body, _, err := hookpayload.Build(hookpayload.FormatJSON, testInput(raw))
	require.NoError(t, err)
	var got map[string]any
	require.NoError(t, json.Unmarshal(body, &got))
	return got["message"].(map[string]any)["text_body"].(string)
}

func TestBuild_JSONPrefersTheLastAlternativeRendition(t *testing.T) {
	// RFC 2046 §5.1.4. Taking the first would hand the receiver the sender's
	// fallback — usually the degraded one — and call it the message.
	text := textBodyOf(t, alternativeMessage)
	assert.Contains(t, text, "the preferred rendition")
	assert.NotContains(t, text, "the fallback rendition")
}

func TestBuild_JSONKeepsTheFirstTextPartOutsideAnAlternative(t *testing.T) {
	// The other half of the rule, and the reason "last wins" cannot simply be
	// applied everywhere: in a multipart/mixed the parts are pieces of one
	// message rather than competing renditions, so a quoted forward must not
	// displace the body the sender actually wrote.
	text := textBodyOf(t, mixedTwoTextPartsMessage)
	assert.Contains(t, text, "the original body")
	assert.NotContains(t, text, "a quoted forward")
}

// Parts is the body Build returns, not yet joined, in every format and with
// every field this server may put above a message.
func TestParts_JoinedAreWhatBuildReturns(t *testing.T) {
	quarantined := testInput(simpleMessage)
	quarantined.Auth.Action = hookpayload.ActionQuarantine
	unverified := testInput(simpleMessage)
	unverified.AuthResultsHeader = ""
	unverified.Auth = hookpayload.Authentication{}

	for name, in := range map[string]hookpayload.Input{
		"accepted":    testInput(simpleMessage),
		"quarantined": quarantined,
		"unverified":  unverified,
	} {
		for _, format := range []string{hookpayload.FormatRaw, hookpayload.FormatJSON} {
			t.Run(name+", "+format, func(t *testing.T) {
				body, wantType, err := hookpayload.Build(format, in)
				require.NoError(t, err)

				parts, gotType, err := hookpayload.Parts(format, in)
				require.NoError(t, err)
				assert.Equal(t, wantType, gotType)
				assert.Equal(t, string(body), string(bytes.Join(parts, nil)))
			})
		}
	}
}

// What Parts is for: the message in a raw body is the message it was given,
// not a copy of it. Build's body is a copy every time, since it is the
// caller's to change.
func TestParts_RawDoesNotCopyTheMessageAndBuildAlwaysDoes(t *testing.T) {
	unverified := testInput(simpleMessage)
	unverified.AuthResultsHeader = ""
	unverified.Auth = hookpayload.Authentication{}

	for name, in := range map[string]hookpayload.Input{
		"under a header":  testInput(simpleMessage),
		"with none above": unverified,
	} {
		t.Run(name, func(t *testing.T) {
			parts, _, err := hookpayload.Parts(hookpayload.FormatRaw, in)
			require.NoError(t, err)
			last := parts[len(parts)-1]
			assert.Same(t, &in.Raw[0], &last[0], "the message was copied into its part")

			body, _, err := hookpayload.Build(hookpayload.FormatRaw, in)
			require.NoError(t, err)
			message := body[len(body)-len(in.Raw):]
			assert.NotSame(t, &in.Raw[0], &message[0], "Build returned the message it was given, not a copy")
		})
	}
}

func TestParts_RejectsAnUnknownFormat(t *testing.T) {
	_, _, err := hookpayload.Parts("xml", testInput(simpleMessage))
	assert.Error(t, err)
}
