package smtpd

import (
	"bytes"
	"errors"
	"io"
	"strings"
	"testing"
	"testing/iotest"

	"github.com/emersion/go-smtp"
	"github.com/mailvault/mailvault/domain/forward"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// What a sender declares only sizes the buffer. The message read is the one
// that was sent, whether the declaration was right, short, long or absent.
func TestReadMessage_ReadsTheWholeMessageWhateverWasDeclared(t *testing.T) {
	message := bytes.Repeat([]byte("0123456789abcdef"), 4096) // 64 KiB

	for name, declared := range map[string]int64{
		"nothing declared":     0,
		"the exact size":       int64(len(message)),
		"less than was sent":   100,
		"more than was sent":   10 * int64(len(message)),
		"more than the limit":  1 << 40,
		"a size below nothing": -1,
	} {
		t.Run(name, func(t *testing.T) {
			// One byte at a time: nothing may depend on how reads fall.
			got, err := readMessage(iotest.OneByteReader(bytes.NewReader(message)), declared, 1<<20)
			require.NoError(t, err)
			assert.True(t, bytes.Equal(message, got))
		})
	}
}

func TestReadMessage_ADeclaredSizeIsReadIntoOneBuffer(t *testing.T) {
	message := bytes.Repeat([]byte("x"), 1<<20)

	got, err := readMessage(bytes.NewReader(message), int64(len(message)), 25<<20)
	require.NoError(t, err)
	require.Len(t, got, len(message))
	// The allocator may round the room up. A buffer that had to grow is at
	// least twice what it was.
	assert.Less(t, cap(got), 2*len(message),
		"the buffer grew while the message was read, which copies it")
}

// A declaration is not held to anything before the message arrives, so what
// it may reserve has to be bounded: by the limit, and by a fixed size on a
// server that has no limit.
func TestReadMessage_ADeclarationReservesNoMoreThanTheLimit(t *testing.T) {
	got, err := readMessage(strings.NewReader("short"), 1<<40, 4096)
	require.NoError(t, err)
	assert.Less(t, cap(got), 2*4096)

	got, err = readMessage(strings.NewReader("short"), 1<<40, 0)
	require.NoError(t, err)
	assert.Less(t, cap(got), 2*unlimitedPrealloc)
}

func TestReadMessage_AReadErrorIsReturnedAsItCame(t *testing.T) {
	for _, declared := range []int64{0, 64} {
		_, err := readMessage(iotest.ErrReader(smtp.ErrDataTooLarge), declared, 1<<20)
		assert.True(t, errors.Is(err, smtp.ErrDataTooLarge),
			"declared %d: the reply for a message over the limit depends on this error", declared)
	}
}

// Through the server: SIZE on MAIL FROM changes nothing about what is
// delivered, and a second message on the connection does not inherit it.
func TestSessionDeliversAMessageWhoseSizeWasDeclared(t *testing.T) {
	fake := &fakeDeliverer{known: map[string]forward.Route{
		"hello@example.com": {AddressID: "a1", Destinations: []string{"x@dest.test"}},
	}}
	addr := startServer(t, testConfig(), fake)

	c, err := smtp.Dial(addr)
	require.NoError(t, err)
	defer func() { _ = c.Close() }()
	require.NoError(t, c.Hello("client.test"))

	first := "Subject: one\r\n\r\n" + strings.Repeat("a line of the body\r\n", 500)
	second := "Subject: two\r\n\r\nshort\r\n"
	for _, m := range []struct {
		body string
		opts *smtp.MailOptions
	}{
		{first, &smtp.MailOptions{Size: int64(len(first))}},
		{second, nil},
	} {
		require.NoError(t, c.Mail("sender@remote.test", m.opts))
		require.NoError(t, c.Rcpt("hello@example.com", nil))
		w, err := c.Data()
		require.NoError(t, err)
		_, err = io.WriteString(w, m.body)
		require.NoError(t, err)
		require.NoError(t, w.Close())
	}
	require.NoError(t, c.Quit())

	delivered, _, _ := fake.snapshot()
	require.Len(t, delivered, 2)
	assert.Equal(t, first, string(delivered[0]))
	assert.Equal(t, second, string(delivered[1]))
}
