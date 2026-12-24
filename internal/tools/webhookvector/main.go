// Command webhookvector prints one real webhook delivery — produced by the
// same signer and payload builder the engine uses — as JSON, for the
// examples repo's contract test. Every key it uses is generated on the spot
// and thrown away; nothing here is a production secret.
//
//	go run ./internal/tools/webhookvector > contract_vector.json
package main

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"time"

	"filippo.io/age"

	"github.com/mailvault/mailvault/internal/hookpayload"
	"github.com/mailvault/mailvault/internal/websign"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run() error {
	seed := make([]byte, 32)
	if _, err := rand.Read(seed); err != nil {
		return err
	}
	signer, err := websign.NewSigner(base64.StdEncoding.EncodeToString(seed), "vector-1")
	if err != nil {
		return err
	}
	identity, err := age.GenerateX25519Identity()
	if err != nil {
		return err
	}

	const recipient = "hooks-test@mailvault.sh"
	raw := []byte("From: Contract Sender <sender@corp.example>\r\n" +
		"To: " + recipient + "\r\n" +
		"Subject: contract vector\r\n" +
		"Message-ID: <contract-vector@corp.example>\r\n" +
		"Date: Sun, 13 Sep 2026 12:00:00 +0000\r\n" +
		"\r\n" +
		"This message exists to pin the webhook wire format.\r\n")
	signedAt := time.Date(2026, 9, 13, 12, 0, 5, 0, time.UTC)
	deliveryID := "00000000-0000-4000-8000-00000000c0de"

	plain, _, err := hookpayload.Build(hookpayload.FormatJSON, hookpayload.Input{
		DeliveryID: deliveryID,
		Recipient:  recipient,
		ReceivedAt: signedAt.Add(-5 * time.Second),
		MailFrom:   "sender@corp.example",
		HeloDomain: "mail.corp.example",
		RemoteIP:   "203.0.113.10",
		Auth: hookpayload.Authentication{
			Action: "accept",
			SPF:    hookpayload.SPF{Result: "pass", Domain: "corp.example"},
			DKIM:   hookpayload.DKIM{Result: "pass", Domain: "corp.example"},
			DMARC:  hookpayload.DMARC{Result: "pass", Policy: "reject", Aligned: true},
		},
		Raw: raw,
	})
	if err != nil {
		return err
	}

	var body bytes.Buffer
	w, err := age.Encrypt(&body, identity.Recipient())
	if err != nil {
		return err
	}
	if _, err := w.Write(plain); err != nil {
		return err
	}
	if err := w.Close(); err != nil {
		return err
	}

	out := map[string]any{
		"key_id":          "vector-1",
		"public_key":      signer.PublicKeyBase64(),
		"signed_at":       signedAt.Unix(),
		"signature":       signer.Sign(signedAt, body.Bytes()),
		"idempotency_key": hookpayload.IdempotencyKey(recipient, raw),
		"delivery_id":     deliveryID,
		"format":          hookpayload.FormatJSON,
		"encryption":      "age",
		"age_identity":    identity.String(),
		"body_base64":     base64.StdEncoding.EncodeToString(body.Bytes()),
		"expect": map[string]string{
			"recipient":   recipient,
			"subject":     "contract vector",
			"auth_action": "accept",
		},
	}
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	return enc.Encode(out)
}
