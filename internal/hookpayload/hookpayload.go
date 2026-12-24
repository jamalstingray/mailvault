// Package hookpayload turns a received message into the body MailVault posts
// to an endpoint, in one of two formats.
//
// raw preserves the message byte for byte so a receiver can re-verify the
// sender's DKIM signature itself. json is the parsed form most receivers
// actually want. Both are built here, in plaintext, and handed straight to
// the encrypter — nothing in this package writes to disk, logs, or retains
// anything between calls.
package hookpayload

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"time"
)

// The two formats an endpoint may choose.
const (
	FormatRaw  = "raw"
	FormatJSON = "json"
)

// SPF, DKIM and DMARC results, flattened from domain/verify for the wire.
type (
	SPF   struct{ Result, Domain string }
	DKIM  struct{ Result, Domain, Selector string }
	DMARC struct {
		Result, Policy string
		Aligned        bool
	}
)

// Authentication is what the verification pipeline concluded.
type Authentication struct {
	Action string
	SPF    SPF
	DKIM   DKIM
	DMARC  DMARC
}

// Input is everything a payload can be built from.
type Input struct {
	DeliveryID  string
	Recipient   string
	ViaCatchAll bool
	ReceivedAt  time.Time

	MailFrom   string
	HeloDomain string
	RemoteIP   string

	// AuthResultsHeader is MailVault's own Authentication-Results field,
	// ending in CRLF, or "" when no verifier ran. Prepended for FormatRaw.
	AuthResultsHeader string
	Auth              Authentication

	// Raw is the message exactly as received, before anything was prepended.
	Raw []byte
}

// Wire types. Field names here are a public contract: renaming one breaks
// every receiver, so they change only with a new format name.
type (
	addressJSON struct {
		Name    string `json:"name"`
		Address string `json:"address"`
	}
	attachmentJSON struct {
		Filename    string `json:"filename"`
		ContentType string `json:"content_type"`
		Size        int    `json:"size"`
		Content     []byte `json:"content"` // []byte marshals as base64
	}
	messageJSON struct {
		MessageID   string              `json:"message_id"`
		From        []addressJSON       `json:"from"`
		To          []addressJSON       `json:"to"`
		CC          []addressJSON       `json:"cc"`
		ReplyTo     []addressJSON       `json:"reply_to"`
		Subject     string              `json:"subject"`
		Date        string              `json:"date"`
		TextBody    string              `json:"text_body"`
		HTMLBody    string              `json:"html_body"`
		Headers     map[string][]string `json:"headers"`
		Attachments []attachmentJSON    `json:"attachments"`
	}
	envelopeJSON struct {
		MailFrom string `json:"mail_from"`
		Helo     string `json:"helo"`
		RemoteIP string `json:"remote_ip"`
	}
	payloadJSON struct {
		DeliveryID  string       `json:"delivery_id"`
		ReceivedAt  string       `json:"received_at"`
		Recipient   string       `json:"recipient"`
		ViaCatchAll bool         `json:"via_catch_all"`
		Envelope    envelopeJSON `json:"envelope"`
		Message     messageJSON  `json:"message"`
		Auth        authJSON     `json:"authentication"`
	}
	authJSON struct {
		Action string `json:"action"`
		SPF    struct {
			Result string `json:"result"`
			Domain string `json:"domain"`
		} `json:"spf"`
		DKIM struct {
			Result   string `json:"result"`
			Domain   string `json:"domain"`
			Selector string `json:"selector"`
		} `json:"dkim"`
		DMARC struct {
			Result  string `json:"result"`
			Policy  string `json:"policy"`
			Aligned bool   `json:"aligned"`
		} `json:"dmarc"`
	}
)

// Build produces the body to post and its Content-Type.
//
// The returned Content-Type describes the PLAINTEXT. When the endpoint is
// encrypted the caller overrides it with application/octet-stream; that
// decision belongs to the poster, which is what knows whether encryption is
// on, not here.
func Build(format string, in Input) ([]byte, string, error) {
	switch format {
	case FormatRaw:
		out := make([]byte, 0, len(in.AuthResultsHeader)+len(in.Raw))
		out = append(out, in.AuthResultsHeader...)
		out = append(out, in.Raw...)
		return out, "message/rfc822", nil

	case FormatJSON:
		p := payloadJSON{
			DeliveryID:  in.DeliveryID,
			ReceivedAt:  in.ReceivedAt.UTC().Format(time.RFC3339),
			Recipient:   in.Recipient,
			ViaCatchAll: in.ViaCatchAll,
			Envelope: envelopeJSON{
				MailFrom: in.MailFrom,
				Helo:     in.HeloDomain,
				RemoteIP: in.RemoteIP,
			},
			// parseMessage never fails: a message this server could not parse
			// still has to be delivered, with the fields it could not fill
			// left empty. Refusing to deliver because a sender is sloppy
			// would lose mail that a human could read fine.
			Message: parseMessage(in.Raw),
		}
		p.Auth.Action = in.Auth.Action
		p.Auth.SPF.Result, p.Auth.SPF.Domain = in.Auth.SPF.Result, in.Auth.SPF.Domain
		p.Auth.DKIM.Result, p.Auth.DKIM.Domain, p.Auth.DKIM.Selector = in.Auth.DKIM.Result, in.Auth.DKIM.Domain, in.Auth.DKIM.Selector
		p.Auth.DMARC.Result, p.Auth.DMARC.Policy, p.Auth.DMARC.Aligned = in.Auth.DMARC.Result, in.Auth.DMARC.Policy, in.Auth.DMARC.Aligned

		body, err := json.Marshal(p)
		if err != nil {
			return nil, "", fmt.Errorf("hookpayload: marshalling json payload: %w", err)
		}
		return body, "application/json", nil

	default:
		return nil, "", fmt.Errorf("hookpayload: unknown format %q", format)
	}
}

// NewDeliveryID names one delivery attempt, in UUID layout.
func NewDeliveryID() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		// A delivery id is for log correlation only; a time-based fallback
		// is better than failing a delivery over it.
		return fmt.Sprintf("t-%d", time.Now().UnixNano())
	}
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

// IdempotencyKey is hex(SHA-256(recipient || raw)), hashed over the message
// exactly as received, before anything was prepended.
//
// It is stable across a sender's retries — a retransmitted DATA is
// byte-identical — and distinct per recipient, which is what makes the
// duplicate-on-451 behaviour cheap for a receiver to absorb. It is
// best-effort: a sender that regenerates the message on retry defeats it,
// and the receiver documentation says so.
func IdempotencyKey(recipient string, raw []byte) string {
	h := sha256.New()
	h.Write([]byte(recipient))
	h.Write([]byte{0})
	h.Write(raw)
	return hex.EncodeToString(h.Sum(nil))
}
