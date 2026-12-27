package agecrypt

import (
	"runtime"
	"testing"

	"filippo.io/age"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The room set aside for a ciphertext has to be enough for it, at every
// size around a chunk's edge, or the buffer grows after all and the message
// is copied again while it is encrypted.
func TestCiphertextSize_IsEnoughAndNotMuchMore(t *testing.T) {
	id, err := age.GenerateX25519Identity()
	require.NoError(t, err)
	recipient := id.Recipient().String()

	for _, n := range []int{0, 1, chunkSize - 1, chunkSize, chunkSize + 1, 3*chunkSize - 1, 3 * chunkSize, 1 << 20} {
		ct, err := Encrypt(make([]byte, n), recipient)
		require.NoError(t, err)

		room := CiphertextSize(n)
		assert.LessOrEqual(t, len(ct), room, "a plaintext of %d bytes", n)
		assert.Less(t, room-len(ct), 128, "a plaintext of %d bytes", n)
		// The allocator may round the room up. A buffer that had to grow
		// is at least twice what it was.
		assert.Less(t, cap(ct), 2*room,
			"a plaintext of %d bytes: the buffer grew while it was written to", n)
	}
}

// Encrypting a message allocates its ciphertext and little else. A buffer
// that grows as it is written to allocates about three times as much, which
// for a message of the largest size is 50 MiB of garbage for each endpoint
// and each inbox it goes to.
func TestEncrypt_AllocatesTheCiphertextOnce(t *testing.T) {
	id, err := age.GenerateX25519Identity()
	require.NoError(t, err)
	recipient := id.Recipient().String()
	plaintext := make([]byte, 4<<20)

	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	_, err = Encrypt(plaintext, recipient)
	runtime.ReadMemStats(&after)
	require.NoError(t, err)

	allocated := after.TotalAlloc - before.TotalAlloc
	assert.Less(t, allocated, uint64(len(plaintext))*3/2,
		"encrypting %d bytes allocated %d", len(plaintext), allocated)
}
