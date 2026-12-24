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
	sig := ed25519.Sign(s.priv, signedBytes(unix, body))
	return fmt.Sprintf("t=%d,k=%s,v1=%s", unix, s.keyID, base64.StdEncoding.EncodeToString(sig))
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
