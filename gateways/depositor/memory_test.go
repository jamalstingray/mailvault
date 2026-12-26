package depositor_test

import (
	"context"
	"io"
	"log/slog"
	"runtime"
	"testing"

	"filippo.io/age"
	"github.com/mailvault/mailvault/domain/forward"
	"github.com/mailvault/mailvault/domain/inbox"
	"github.com/mailvault/mailvault/gateways/depositor"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// keepNothing is a sink that stores nothing, so what the benchmark sees is
// what building and encrypting one message costs, not what a store does
// with the ciphertext afterwards.
type keepNothing struct{}

func (keepNothing) Deposit(context.Context, inbox.Deposit) (bool, error) { return true, nil }

// BenchmarkDeposit measures what storing one message in one inbox allocates:
// the JSON payload, which carries the message in base64, and its ciphertext.
// Run it with:
//
//	go test ./gateways/depositor/ -run '^$' -bench Deposit -benchmem
//
// The limit is INBOX_MAX_MESSAGE_BYTES' default, 5 MiB of ciphertext, so the
// 3 MiB message is about the largest an inbox takes and the 25 MiB one, the
// largest SMTP accepts, is refused: its row is what a refusal costs.
func BenchmarkDeposit(b *testing.B) {
	const inboxLimit = 5 << 20

	id, err := age.GenerateX25519Identity()
	if err != nil {
		b.Fatal(err)
	}
	d, err := depositor.New(depositor.Config{
		Sink:            keepNothing{},
		MaxMessageBytes: inboxLimit,
		Log:             slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	if err != nil {
		b.Fatal(err)
	}
	targets := []forward.DepositTarget{target("inbox-1", id)}

	sizes := []struct {
		name   string
		bytes  int
		stored bool
	}{
		{"64KiB", 64 << 10, true},
		{"1MiB", 1 << 20, true},
		{"3MiB", 3 << 20, true},
		{"25MiB refused", 25 << 20, false},
	}
	for _, size := range sizes {
		raw := mail(size.bytes)
		b.Run(size.name, func(b *testing.B) {
			b.SetBytes(int64(len(raw)))
			b.ReportAllocs()
			for b.Loop() {
				out, err := d.Deposit(context.Background(), targets, raw, envelope())
				if err != nil {
					b.Fatal(err)
				}
				if stored := out[0].Err == nil; stored != size.stored {
					b.Fatalf("stored = %v, want %v: %v", stored, size.stored, out[0].Err)
				}
			}
		})
	}
}

// A message already longer than the limit cannot fit: its payload carries it
// in base64 and the ciphertext is longer still. So it is refused on its own
// length, before a payload several times its size is built to be measured.
func TestDeposit_AMessageLongerThanTheLimitIsRefusedWithoutBuildingItsPayload(t *testing.T) {
	const limit = 64 << 10
	raw := mail(1 << 20)
	sink := &fakeSink{}
	d := newDepositor(t, sink, limit, io.Discard)
	targets := []forward.DepositTarget{target("in-1", newIdentity(t))}

	refuse := func() []forward.DepositOutcome {
		out, err := d.Deposit(context.Background(), targets, raw, envelope())
		require.NoError(t, err)
		return out
	}
	out := refuse()

	const runs = 10
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	for range runs {
		refuse()
	}
	runtime.ReadMemStats(&after)
	perRefusal := (after.TotalAlloc - before.TotalAlloc) / runs

	pe := postError(t, out[0].Err)
	assert.True(t, pe.Permanent)
	assert.Equal(t, "message exceeds the inbox message limit", pe.Reason)
	assert.Empty(t, sink.got)
	assert.Less(t, perRefusal, uint64(len(raw)/4),
		"refusing a %d byte message allocated %d bytes", len(raw), perRefusal)
}

// A message under the limit whose payload is over it is still refused: the
// early check is a shortcut, not the limit.
func TestDeposit_AMessageUnderTheLimitWhosePayloadIsOverItIsStillRefused(t *testing.T) {
	const limit = 64 << 10
	raw := mail(limit - 1024) // fits; its base64 does not
	sink := &fakeSink{}
	d := newDepositor(t, sink, limit, io.Discard)

	out, err := d.Deposit(context.Background(), []forward.DepositTarget{target("in-1", newIdentity(t))}, raw, envelope())

	require.NoError(t, err)
	pe := postError(t, out[0].Err)
	assert.True(t, pe.Permanent)
	assert.Equal(t, "message exceeds the inbox message limit", pe.Reason)
	assert.Empty(t, sink.got)
}

// mail is a well-formed message of about size bytes.
func mail(size int) []byte {
	const header = "From: a@sender.test\r\nTo: main@example.com\r\nSubject: hi\r\n\r\n"
	const line = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789\r\n"
	raw := make([]byte, 0, size+len(line))
	raw = append(raw, header...)
	for len(raw) < size {
		raw = append(raw, line...)
	}
	return raw
}
