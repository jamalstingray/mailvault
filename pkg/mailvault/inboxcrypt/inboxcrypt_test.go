package inboxcrypt

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"filippo.io/age"
	"github.com/mailvault/mailvault/internal/agecrypt"
	"github.com/mailvault/mailvault/internal/hookpayload"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func newIdentity(t *testing.T) (identity, recipient string) {
	t.Helper()
	identity, recipient, err := NewIdentity()
	require.NoError(t, err)
	return identity, recipient
}

func TestNewIdentity_RecipientMatches(t *testing.T) {
	identity, recipient := newIdentity(t)
	assert.True(t, strings.HasPrefix(identity, "AGE-SECRET-KEY-1"))
	assert.True(t, strings.HasPrefix(recipient, "age1"))

	got, err := Recipient(identity)
	require.NoError(t, err)
	assert.Equal(t, recipient, got)
}

func TestIdentityFile_RoundTripsAndIsWhatAgeKeygenWrites(t *testing.T) {
	identity, recipient := newIdentity(t)
	created := time.Date(2026, 12, 22, 10, 30, 0, 0, time.UTC)

	file := FormatIdentityFile(identity, recipient, created)
	assert.Equal(t,
		"# created: 2026-12-22T10:30:00Z\n# public key: "+recipient+"\n"+identity+"\n",
		string(file))

	got, err := ParseIdentityFile(file)
	require.NoError(t, err)
	assert.Equal(t, identity, got)

	ids, err := age.ParseIdentities(bytes.NewReader(file))
	require.NoError(t, err)
	assert.Len(t, ids, 1)

	got, err = ParseIdentityFile([]byte("\r\n# a note\r\n\r\n  " + identity + "\r\n"))
	require.NoError(t, err)
	assert.Equal(t, identity, got)
}

func TestIdentity_ErrorsNeverEchoTheInput(t *testing.T) {
	identity, _ := newIdentity(t)
	secret := strings.TrimPrefix(identity, "AGE-SECRET-KEY-1")

	for name, input := range map[string]string{
		"truncated":      identity[:len(identity)-3],
		"bad checksum":   identity[:len(identity)-1] + "!",
		"no separator":   strings.Replace(identity, "KEY-1", "KEY-", 1),
		"prefixed":       "key=" + identity,
		"trailing words": identity + " mine",
		"foreign type":   secret + "1" + secret,
	} {
		t.Run(name, func(t *testing.T) {
			for _, call := range []func() (string, error){
				func() (string, error) { return ParseIdentityFile([]byte(input + "\n")) },
				func() (string, error) { return Recipient(input) },
			} {
				got, err := call()
				require.Error(t, err)
				assert.Empty(t, got)
				assert.NotContains(t, strings.ToUpper(err.Error()), secret[:8])
			}
			_, err := Decrypt([]byte("x"), input)
			require.Error(t, err)
			assert.NotContains(t, strings.ToUpper(err.Error()), secret[:8])
		})
	}

	_, err := ParseIdentityFile([]byte("# only comments\n\n"))
	require.Error(t, err)
}

func TestDecrypt_OpensWhatTheServerEncrypts(t *testing.T) {
	identity, recipient := newIdentity(t)
	plain := bytes.Repeat([]byte("mail "), 50_000) // more than one age chunk

	ciphertext, err := agecrypt.Encrypt(plain, recipient)
	require.NoError(t, err)

	got, err := Decrypt(ciphertext, identity)
	require.NoError(t, err)
	assert.Equal(t, plain, got)
}

func TestDecrypt_TheWrongKeyIsErrWrongKey(t *testing.T) {
	_, recipient := newIdentity(t)
	other, _ := newIdentity(t)
	ciphertext, err := agecrypt.Encrypt([]byte("hello"), recipient)
	require.NoError(t, err)

	got, err := Decrypt(ciphertext, other)
	require.ErrorIs(t, err, ErrWrongKey)
	assert.Nil(t, got)
}

func TestDecrypt_GarbageIsAnErrorNotAPanic(t *testing.T) {
	identity, recipient := newIdentity(t)
	whole, err := agecrypt.Encrypt(bytes.Repeat([]byte("x"), 100_000), recipient)
	require.NoError(t, err)

	for name, ciphertext := range map[string][]byte{
		"nil":              nil,
		"one byte":         []byte("x"),
		"truncated header": whole[:40],
		// Past the first chunk, so some plaintext decrypts before the failure.
		"truncated payload": whole[:len(whole)-10],
	} {
		t.Run(name, func(t *testing.T) {
			got, err := Decrypt(ciphertext, identity)
			require.Error(t, err)
			assert.NotErrorIs(t, err, ErrWrongKey)
			assert.Nil(t, got)
		})
	}
}

func TestParse_ReadsThePayloadTheServerBuilds(t *testing.T) {
	body, _, err := hookpayload.Build(hookpayload.FormatJSON, hookpayload.Input{
		DeliveryID:  "8f14e45f-ceea-167a-5a36-dedd4bea2543",
		Recipient:   "hi@example.com",
		ViaCatchAll: true,
		ReceivedAt:  time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC),
		MailFrom:    "sender@corp.example",
		HeloDomain:  "mail.corp.example",
		RemoteIP:    "203.0.113.10",
		Auth:        hookpayload.Authentication{Action: "accept"},
		Raw: []byte("Message-ID: <abc@corp.example>\r\n" +
			"From: A Sender <sender@corp.example>\r\n" +
			"Subject: quarterly numbers\r\n" +
			"Date: Tue, 22 Dec 2026 12:00:00 +0000\r\n" +
			"Content-Type: multipart/alternative; boundary=b\r\n\r\n" +
			"--b\r\nContent-Type: text/plain\r\n\r\nplain words\r\n" +
			"--b\r\nContent-Type: text/html\r\n\r\n<p>html words</p>\r\n--b--\r\n"),
	})
	require.NoError(t, err)

	p, err := Parse(body)
	require.NoError(t, err)

	assert.Equal(t, "8f14e45f-ceea-167a-5a36-dedd4bea2543", p.DeliveryID)
	assert.Equal(t, "2026-12-22T12:00:00Z", p.ReceivedAt)
	assert.Equal(t, "hi@example.com", p.Recipient)
	assert.True(t, p.ViaCatchAll)
	assert.Equal(t, "sender@corp.example", p.Envelope.MailFrom)
	assert.Equal(t, "mail.corp.example", p.Envelope.Helo)
	assert.Equal(t, "203.0.113.10", p.Envelope.RemoteIP)
	assert.Equal(t, "<abc@corp.example>", p.Message.MessageID)
	assert.Equal(t, []Address{{Name: "A Sender", Address: "sender@corp.example"}}, p.Message.From)
	assert.Equal(t, "quarterly numbers", p.Message.Subject)
	assert.Equal(t, "Tue, 22 Dec 2026 12:00:00 +0000", p.Message.Date)
	assert.Equal(t, "plain words", p.Message.TextBody)
	assert.Equal(t, "<p>html words</p>", p.Message.HTMLBody)
	assert.Equal(t, "accept", p.Authentication.Action)

	_, err = Parse([]byte("not json"))
	require.Error(t, err)
}

func TestValidateRecipient(t *testing.T) {
	identity, recipient, err := NewIdentity()
	require.NoError(t, err)

	require.NoError(t, ValidateRecipient(recipient))
	require.NoError(t, ValidateRecipient("  "+recipient+"\n"))

	bad := map[string]string{
		"secret key":     identity,
		"whole key file": string(FormatIdentityFile(identity, recipient, time.Now())),
		"empty":          "",
		"two recipients": recipient + "\n" + recipient,
		"ssh public key": "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIJsw0aPQjsxdNScCVzfJxyYvzjjoVfOnHNcp3qCoR3Lq a@b",
		"arbitrary":      "correct horse battery staple",
	}
	for name, value := range bad {
		t.Run(name, func(t *testing.T) {
			err := ValidateRecipient(value)
			require.Error(t, err)
			// Fixed text, whatever the input: nothing of it can be quoted.
			assert.Equal(t, ValidateRecipient("x").Error(), err.Error())
			if value != "" {
				assert.NotContains(t, err.Error(), value)
			}
		})
	}
}
