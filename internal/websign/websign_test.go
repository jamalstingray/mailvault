package websign_test

import (
	"crypto/ed25519"
	"encoding/base64"
	"testing"
	"time"

	"github.com/mailvault/mailvault/internal/websign"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func newTestSigner(t *testing.T) *websign.Signer {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(nil)
	require.NoError(t, err)
	seed := base64.StdEncoding.EncodeToString(priv.Seed())
	s, err := websign.NewSigner(seed, "2026-09")
	require.NoError(t, err)
	return s
}

func TestSign_ProducesAVerifiableHeader(t *testing.T) {
	s := newTestSigner(t)
	now := time.Unix(1_800_000_000, 0)
	body := []byte("ciphertext bytes")

	header := s.Sign(now, body)

	assert.Contains(t, header, "t=1800000000")
	assert.Contains(t, header, "k=2026-09")
	assert.Contains(t, header, "v1=")

	err := websign.Verify(header, body, s.PublicKeyBase64(), now, 5*time.Minute)
	assert.NoError(t, err)
}

func TestVerify_RejectsATamperedBody(t *testing.T) {
	s := newTestSigner(t)
	now := time.Unix(1_800_000_000, 0)
	body := []byte("ciphertext bytes")
	header := s.Sign(now, body)

	tampered := append([]byte(nil), body...)
	tampered[0] ^= 0x01

	err := websign.Verify(header, tampered, s.PublicKeyBase64(), now, 5*time.Minute)
	assert.ErrorIs(t, err, websign.ErrBadSignature)
}

func TestVerify_RejectsAnotherKeysSignature(t *testing.T) {
	a, b := newTestSigner(t), newTestSigner(t)
	now := time.Unix(1_800_000_000, 0)
	body := []byte("ciphertext bytes")

	err := websign.Verify(a.Sign(now, body), body, b.PublicKeyBase64(), now, 5*time.Minute)
	assert.ErrorIs(t, err, websign.ErrBadSignature)
}

func TestVerify_RejectsAStaleTimestamp(t *testing.T) {
	s := newTestSigner(t)
	signed := time.Unix(1_800_000_000, 0)
	body := []byte("ciphertext bytes")
	header := s.Sign(signed, body)

	// Six minutes later, with a five minute tolerance.
	err := websign.Verify(header, body, s.PublicKeyBase64(), signed.Add(6*time.Minute), 5*time.Minute)
	assert.ErrorIs(t, err, websign.ErrStaleSignature)
}

func TestVerify_RejectsAFutureTimestampBeyondTolerance(t *testing.T) {
	// A signature from the future is as suspicious as one from the past:
	// without this, an attacker who can replay can also postdate.
	s := newTestSigner(t)
	signed := time.Unix(1_800_000_000, 0)
	body := []byte("ciphertext bytes")
	header := s.Sign(signed, body)

	err := websign.Verify(header, body, s.PublicKeyBase64(), signed.Add(-6*time.Minute), 5*time.Minute)
	assert.ErrorIs(t, err, websign.ErrStaleSignature)
}

func TestVerify_RejectsMalformedHeaders(t *testing.T) {
	s := newTestSigner(t)
	now := time.Unix(1_800_000_000, 0)
	body := []byte("x")

	for _, header := range []string{
		"",
		"t=1800000000",
		"k=2026-09,v1=AAAA",
		"t=notanumber,k=2026-09,v1=AAAA",
		"t=1800000000,k=2026-09,v1=!!!not-base64!!!",
		"t=1800000000,k=2026-09",
	} {
		err := websign.Verify(header, body, s.PublicKeyBase64(), now, 5*time.Minute)
		assert.ErrorIs(t, err, websign.ErrMalformedHeader, "header %q", header)
	}
}

func TestSign_TimestampIsPartOfWhatIsSigned(t *testing.T) {
	// Moving the timestamp without re-signing must not verify, or the
	// replay window is decorative.
	s := newTestSigner(t)
	body := []byte("ciphertext bytes")
	header := s.Sign(time.Unix(1_800_000_000, 0), body)

	forged := "t=1800000600," + header[len("t=1800000000,"):]
	err := websign.Verify(forged, body, s.PublicKeyBase64(), time.Unix(1_800_000_600, 0), 5*time.Minute)
	assert.ErrorIs(t, err, websign.ErrBadSignature)
}

func TestNewSigner_RejectsABadSeed(t *testing.T) {
	for _, seed := range []string{"", "short", base64.StdEncoding.EncodeToString([]byte("only-sixteen!!!!"))} {
		_, err := websign.NewSigner(seed, "1")
		assert.Error(t, err, "seed %q", seed)
	}
}

// A Body is signed where it was written, and what a receiver gets must not
// depend on which way the server signed: the header is the one Sign gives
// for the same bytes at the same time, and the body has no timestamp in it.
func TestSignBody_IsSignOfTheSameBytes(t *testing.T) {
	s := newTestSigner(t)
	now := time.Unix(1_800_000_000, 0)

	for name, parts := range map[string][]string{
		"nothing":                {},
		"one write":              {"ciphertext bytes"},
		"several":                {"Authentication-Results: mx.test; spf=pass\r\n", "Subject: hi\r\n\r\n", "body\r\n"},
		"more than was reserved": {string(make([]byte, 4096)), "and the rest"},
	} {
		t.Run(name, func(t *testing.T) {
			body := websign.NewBody(now, 16)
			want := ""
			for _, part := range parts {
				n, err := body.Write([]byte(part))
				require.NoError(t, err)
				require.Equal(t, len(part), n)
				want += part
			}

			assert.Equal(t, want, string(body.Bytes()))
			header := s.SignBody(body)
			assert.Equal(t, s.Sign(now, []byte(want)), header)
			assert.NoError(t, websign.Verify(header, body.Bytes(), s.PublicKeyBase64(), now, 5*time.Minute))
		})
	}
}
