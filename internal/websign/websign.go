// Package websign signs webhook payloads with Ed25519 and encodes the
// signature into the X-MailVault-Signature header.
//
// Asymmetric rather than the HMAC most webhook APIs use, for one
// architectural reason: the SMTP role holds no database credentials on
// purpose, and per-endpoint HMAC secrets would have to be shipped to that
// internet-facing pod on every resolve. One server-held private key means
// receivers store only a public key, and nothing at a receiver can leak the
// ability to forge.
//
// The header keeps Stripe's comma-keyed shape (t=,k=,v1=) because that is a
// format receivers already have parsing habits for, even though v1 here is
// an Ed25519 signature rather than an HMAC.
package websign

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
)

var (
	// ErrMalformedHeader: the header is not t=,k=,v1= with parseable parts.
	ErrMalformedHeader = errors.New("websign: malformed signature header")
	// ErrBadSignature: well-formed, but does not verify against the key.
	ErrBadSignature = errors.New("websign: signature does not verify")
	// ErrStaleSignature: verifies, but the timestamp is outside tolerance in
	// either direction.
	ErrStaleSignature = errors.New("websign: signature timestamp outside tolerance")
)

// Signer holds the server's signing key. One per process.
type Signer struct {
	priv  ed25519.PrivateKey
	keyID string
}

// NewSigner builds a Signer from a base64 32-byte Ed25519 seed and a key id.
// The seed, not the 64-byte expanded private key: a seed is what an operator
// can generate with `head -c 32 /dev/urandom | base64` and is half as much
// to mishandle.
func NewSigner(seedBase64, keyID string) (*Signer, error) {
	if keyID == "" {
		return nil, errors.New("websign: key id is required")
	}
	seed, err := base64.StdEncoding.DecodeString(strings.TrimSpace(seedBase64))
	if err != nil {
		return nil, fmt.Errorf("websign: seed is not valid base64: %w", err)
	}
	if len(seed) != ed25519.SeedSize {
		return nil, fmt.Errorf("websign: seed must be %d bytes, got %d", ed25519.SeedSize, len(seed))
	}
	return &Signer{priv: ed25519.NewKeyFromSeed(seed), keyID: keyID}, nil
}

// KeyID is the identifier published alongside the public key.
func (s *Signer) KeyID() string { return s.keyID }

// PublicKeyBase64 is the verifying half, for /.well-known/mailvault-webhook-keys.
func (s *Signer) PublicKeyBase64() string {
	return base64.StdEncoding.EncodeToString(s.priv.Public().(ed25519.PublicKey))
}

// signedBytes is the exact preimage both Sign and Verify must agree on:
// the decimal unix timestamp, a literal ".", then the body as posted.
//
// The timestamp is inside the signature, which is what makes the receiver's
// replay window meaningful — otherwise an attacker could replay a captured
// body with a fresh t= and it would still verify.
func signedBytes(unix int64, body []byte) []byte {
	prefix := strconv.FormatInt(unix, 10) + "."
	out := make([]byte, 0, len(prefix)+len(body))
	out = append(out, prefix...)
	return append(out, body...)
}

// Sign returns the full X-MailVault-Signature header value for body at ts.
//
// body is the payload exactly as it will be posted — the ciphertext, when
// the endpoint is encrypted. Signing the ciphertext rather than the
// plaintext lets a receiver reject a forged body before it touches its
// private key.
func (s *Signer) Sign(ts time.Time, body []byte) string {
	unix := ts.Unix()
	return s.header(unix, signedBytes(unix, body))
}

// header signs preimage and puts the signature in the header's form.
func (s *Signer) header(unix int64, preimage []byte) string {
	sig := ed25519.Sign(s.priv, preimage)
	return fmt.Sprintf("t=%d,k=%s,v1=%s", unix, s.keyID, base64.StdEncoding.EncodeToString(sig))
}

// Body is a body to post, written where it can be signed without being
// copied.
//
// What is signed is the timestamp, a ".", then the body, and Ed25519 signs
// one piece of memory. Sign makes that piece from a body it is handed, which
// is a second copy of it: nothing for a challenge, and 25 MiB for a message
// of the largest size. A Body starts with the timestamp and has the body
// written after it, so the two are one piece from the start.
type Body struct {
	unix   int64
	prefix int
	buf    *bytes.Buffer
}

// NewBody starts a body that will be signed as posted at ts. size is how
// long the body is expected to be: the room is set aside at once, and a
// longer body is taken all the same.
func NewBody(ts time.Time, size int) *Body {
	unix := ts.Unix()
	prefix := strconv.FormatInt(unix, 10) + "."
	buf := bytes.NewBuffer(make([]byte, 0, len(prefix)+size))
	buf.WriteString(prefix)
	return &Body{unix: unix, prefix: len(prefix), buf: buf}
}

// Write adds p to the end of the body. It never fails.
func (b *Body) Write(p []byte) (int, error) { return b.buf.Write(p) }

// Bytes is the body as written so far, which is what to post. It is valid
// until the next Write.
func (b *Body) Bytes() []byte { return b.buf.Bytes()[b.prefix:] }

// SignBody returns the X-MailVault-Signature header value for b: the one
// Sign returns for b.Bytes() at the time b was started with.
func (s *Signer) SignBody(b *Body) string {
	return s.header(b.unix, b.buf.Bytes())
}

// Verify checks a header against body and a base64 Ed25519 public key. It is
// the reference implementation the receiver documentation is generated from,
// and the tests use it as the counterparty to Sign.
//
// tolerance is applied in both directions: a signature far in the future is
// no more acceptable than one far in the past.
func Verify(header string, body []byte, publicKeyBase64 string, now time.Time, tolerance time.Duration) error {
	var tsPart, sigPart string
	var haveTS, haveSig bool
	for _, field := range strings.Split(header, ",") {
		k, v, ok := strings.Cut(strings.TrimSpace(field), "=")
		if !ok {
			continue
		}
		switch k {
		case "t":
			tsPart, haveTS = v, true
		case "v1":
			sigPart, haveSig = v, true
		}
	}
	if !haveTS || !haveSig {
		return ErrMalformedHeader
	}

	unix, err := strconv.ParseInt(tsPart, 10, 64)
	if err != nil {
		return fmt.Errorf("%w: timestamp: %v", ErrMalformedHeader, err)
	}
	sig, err := base64.StdEncoding.DecodeString(sigPart)
	if err != nil {
		return fmt.Errorf("%w: signature: %v", ErrMalformedHeader, err)
	}
	pub, err := base64.StdEncoding.DecodeString(publicKeyBase64)
	if err != nil || len(pub) != ed25519.PublicKeySize {
		return fmt.Errorf("%w: public key", ErrMalformedHeader)
	}

	// Signature before freshness: a stale-but-authentic signature and a
	// forged one are different problems, and reporting the forgery first
	// keeps ErrStaleSignature meaning what it says.
	if !ed25519.Verify(ed25519.PublicKey(pub), signedBytes(unix, body), sig) {
		return ErrBadSignature
	}

	skew := now.Sub(time.Unix(unix, 0))
	if skew < 0 {
		skew = -skew
	}
	if skew > tolerance {
		return ErrStaleSignature
	}
	return nil
}
