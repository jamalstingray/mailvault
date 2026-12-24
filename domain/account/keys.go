package account

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
)

// KeyPrefix makes leaked keys greppable in logs and lets Authenticate refuse
// obviously wrong input without a database round trip.
const KeyPrefix = "mv_"

const keyBytes = 32

// HashKey returns the hex-encoded SHA-256 digest of plaintext. Only this
// digest is ever persisted or logged; the plaintext key is shown to the
// caller once, at creation time, and never stored.
func HashKey(plaintext string) string {
	sum := sha256.Sum256([]byte(plaintext))
	return hex.EncodeToString(sum[:])
}

func newKey() (plaintext, hash string, err error) {
	buf := make([]byte, keyBytes)
	if _, err := rand.Read(buf); err != nil {
		return "", "", fmt.Errorf("generating api key: %w", err)
	}
	plaintext = KeyPrefix + base64.RawURLEncoding.EncodeToString(buf)
	return plaintext, HashKey(plaintext), nil
}
