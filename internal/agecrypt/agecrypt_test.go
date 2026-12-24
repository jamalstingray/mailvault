package agecrypt_test

import (
	"bytes"
	"io"
	"strings"
	"testing"

	"filippo.io/age"
	"github.com/mailvault/mailvault/internal/agecrypt"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestEncrypt_RoundTripsThroughARealIdentity(t *testing.T) {
	id, err := age.GenerateX25519Identity()
	require.NoError(t, err)

	plaintext := []byte("Subject: hello\r\n\r\nbody bytes\r\n")

	ct, err := agecrypt.Encrypt(plaintext, id.Recipient().String())
	require.NoError(t, err)

	// The ciphertext must not contain the plaintext. This is the whole point
	// of the package, and it fails loudly if Encrypt ever becomes a passthrough.
	assert.False(t, bytes.Contains(ct, []byte("body bytes")),
		"ciphertext leaked plaintext")

	r, err := age.Decrypt(bytes.NewReader(ct), id)
	require.NoError(t, err)
	got, err := io.ReadAll(r)
	require.NoError(t, err)
	assert.Equal(t, plaintext, got)
}

func TestEncrypt_IsNotDeterministic(t *testing.T) {
	// age uses a fresh file key per encryption. Two encryptions of identical
	// plaintext to the same recipient must differ, or an observer could tell
	// that the same message went to the same place twice.
	id, err := age.GenerateX25519Identity()
	require.NoError(t, err)

	a, err := agecrypt.Encrypt([]byte("same"), id.Recipient().String())
	require.NoError(t, err)
	b, err := agecrypt.Encrypt([]byte("same"), id.Recipient().String())
	require.NoError(t, err)

	assert.NotEqual(t, a, b)
}

func TestParseRecipient_RejectsEverythingButX25519(t *testing.T) {
	id, err := age.GenerateX25519Identity()
	require.NoError(t, err)

	tests := []struct {
		name  string
		input string
		ok    bool
	}{
		{"x25519", id.Recipient().String(), true},
		{"ssh key", "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGx nobody@example", false},
		{"empty", "", false},
		{"garbage", "not-a-key", false},
		{"truncated", id.Recipient().String()[:20], false},
		{"uppercased", strings.ToUpper(id.Recipient().String()), false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := agecrypt.ParseRecipient(tc.input)
			if tc.ok {
				assert.NoError(t, err)
				return
			}
			assert.Error(t, err)
		})
	}
}

func TestEncrypt_RejectsABadRecipientWithoutProducingOutput(t *testing.T) {
	ct, err := agecrypt.Encrypt([]byte("secret"), "not-a-key")
	assert.Error(t, err)
	assert.Nil(t, ct, "no ciphertext may be returned alongside an error")
}
