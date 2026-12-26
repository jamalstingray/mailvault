package forward

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"runtime"
	"testing"
	"time"

	"github.com/mailvault/mailvault/domain/verify"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The sinks below accept a message and keep nothing, so what a measurement
// sees is what Deliver itself allocates, not what a fake copies in order to
// assert on it later.

type discardRelay struct{ bytes int }

func (d *discardRelay) Send(_ context.Context, _ string, to []string, raw []byte) ([]Outcome, error) {
	d.bytes += len(raw)
	return make([]Outcome, len(to)), nil
}

type discardPoster struct{}

func (discardPoster) Post(_ context.Context, targets []PostTarget, _ []byte, _ PostEnvelope) ([]PostOutcome, error) {
	out := make([]PostOutcome, len(targets))
	for i, t := range targets {
		out[i].EndpointID = t.Endpoint.ID
	}
	return out, nil
}

type discardDepositor struct{}

func (discardDepositor) Deposit(_ context.Context, targets []DepositTarget, _ []byte, _ PostEnvelope) ([]DepositOutcome, error) {
	out := make([]DepositOutcome, len(targets))
	for i, t := range targets {
		out[i].InboxID = t.Inbox.ID
	}
	return out, nil
}

func measuredUC(relay Relay) *UseCase {
	uc := New(&fakeRepo{}, relay, discardPoster{}, discardDepositor{},
		Config{BounceAddress: "mailer-daemon@mx.test", Hostname: "mx.test"},
		slog.New(slog.NewTextHandler(io.Discard, nil)))
	uc.now = func() time.Time { return time.Date(2026, 9, 4, 12, 0, 0, 0, time.UTC) }
	return uc
}

// message is a well-formed message of about size bytes.
func message(size int) []byte {
	const header = "From: a@sender.test\r\nTo: hello@example.com\r\nSubject: hi\r\n\r\n"
	const line = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789\r\n"
	raw := make([]byte, 0, size+len(line))
	raw = append(raw, header...)
	for len(raw) < size {
		raw = append(raw, line...)
	}
	return raw
}

// The routes a delivery can have, by what they need from the relay.
func measuredRoutes() map[string][]Route {
	relayed := route("addr-1", "hi@example.com", "you@elsewhere.test")

	inboxOnly := routeWithInbox("inbox-1")
	inboxOnly.Destinations = nil

	endpointOnly := routeWithEndpoint("ep-1")
	endpointOnly.Destinations = nil

	inboxAndRelay := routeWithInbox("inbox-1")

	return map[string][]Route{
		"relay":           {relayed},
		"inbox only":      {inboxOnly},
		"endpoint only":   {endpointOnly},
		"inbox and relay": {inboxAndRelay},
	}
}

func measuredEnvelope() Envelope {
	e := env()
	e.Action = verify.ActionAccept
	return e
}

// allocatedPerDelivery is the number of bytes one call to deliver allocates,
// averaged over several.
func allocatedPerDelivery(deliver func()) uint64 {
	const runs = 20
	deliver() // anything allocated once is not what is being measured

	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	for range runs {
		deliver()
	}
	runtime.ReadMemStats(&after)
	return (after.TotalAlloc - before.TotalAlloc) / runs
}

// A message that goes only to an inbox or an endpoint is handed to them as
// it arrived. The copy with the trace headers in front is the relay's, and
// a delivery that relays nothing must not pay for it: at the largest message
// the server accepts that is 25 MB per connection in DATA.
func TestDeliver_WithoutARelayDestinationTheMessageIsNotCopied(t *testing.T) {
	const size = 1 << 20
	raw := message(size)
	routes := measuredRoutes()

	for _, name := range []string{"inbox only", "endpoint only"} {
		t.Run(name, func(t *testing.T) {
			relay := &discardRelay{}
			uc := measuredUC(relay)

			got := allocatedPerDelivery(func() {
				require.NoError(t, uc.Deliver(context.Background(), routes[name], raw, measuredEnvelope()))
			})

			assert.Zero(t, relay.bytes, "nothing was relayed")
			assert.Less(t, got, uint64(size/4),
				"a %d byte message with no relay destination allocated %d bytes per delivery", len(raw), got)
		})
	}
}

// The relay still gets the whole message behind its trace headers: the copy
// that was moved is the one it is sent.
func TestDeliver_TheRelayCopyIsThePrefixThenTheMessage(t *testing.T) {
	raw := message(64 << 10)
	relay := newFakeRelay()
	uc := newUC(relay, nil)

	require.NoError(t, uc.Deliver(context.Background(), measuredRoutes()["relay"], raw, measuredEnvelope()))

	require.Len(t, relay.sends, 1)
	sent := relay.sends[0].raw
	require.Greater(t, len(sent), len(raw))
	prefix := sent[:len(sent)-len(raw)]
	assert.Equal(t, raw, sent[len(prefix):], "the message, byte for byte, after the prefix")
	assert.Contains(t, string(prefix), "Received: ")
	assert.Contains(t, string(prefix), "Authentication-Results: mx.test; spf=pass\r\n")
}

// BenchmarkDeliver measures what one delivery allocates, by message size and
// by where the message goes. Run it with:
//
//	go test ./domain/forward/ -run '^$' -bench Deliver -benchmem
//
// The sinks discard what they are given, so B/op is Deliver's own share: the
// relay's copy of the message, or nothing. What a real inbox or endpoint adds
// on top is measured where it is built, in gateways/depositor.
func BenchmarkDeliver(b *testing.B) {
	sizes := []struct {
		name  string
		bytes int
	}{
		{"64KiB", 64 << 10},
		{"1MiB", 1 << 20},
		{"25MiB", 25 << 20}, // SMTP_MAX_MESSAGE_BYTES' default
	}
	routes := measuredRoutes()

	for _, size := range sizes {
		raw := message(size.bytes)
		for _, name := range []string{"relay", "inbox only", "endpoint only", "inbox and relay"} {
			b.Run(fmt.Sprintf("%s/%s", size.name, name), func(b *testing.B) {
				uc := measuredUC(&discardRelay{})
				e := measuredEnvelope()
				b.SetBytes(int64(len(raw)))
				b.ReportAllocs()
				for b.Loop() {
					if err := uc.Deliver(context.Background(), routes[name], raw, e); err != nil {
						b.Fatal(err)
					}
				}
			})
		}
	}
}

// BenchmarkDeliverConcurrent is the same delivery from as many goroutines as
// SMTP_MAX_CONCURRENT_CONNECTIONS allows connections by default, ten, each
// with a message of its own: the shape of a busy listener.
func BenchmarkDeliverConcurrent(b *testing.B) {
	const connections = 10
	routes := measuredRoutes()
	raw := message(1 << 20)

	for _, name := range []string{"relay", "inbox only"} {
		b.Run("1MiB/"+name, func(b *testing.B) {
			uc := measuredUC(&nopRelay{})
			e := measuredEnvelope()
			b.SetParallelism(connections)
			b.ReportAllocs()
			b.RunParallel(func(pb *testing.PB) {
				for pb.Next() {
					if err := uc.Deliver(context.Background(), routes[name], raw, e); err != nil {
						b.Error(err)
						return
					}
				}
			})
		})
	}
}

// nopRelay is discardRelay without the counter, so goroutines share nothing.
type nopRelay struct{}

func (nopRelay) Send(_ context.Context, _ string, to []string, _ []byte) ([]Outcome, error) {
	return make([]Outcome, len(to)), nil
}
