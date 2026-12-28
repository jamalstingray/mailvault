package daemon

import (
	"runtime"
	"testing"
)

// TestAMessageIsAllocatedWithinItsBudget holds the line on how many times a
// message is copied on its way through the server.
//
// The server holds a whole message in memory while it delivers it, and every
// copy of it made on the way is memory the process has while the connection
// is open: that, times the connections in DATA at once, is what a host has
// to have (docs/running.md, "Memory under load"). A copy is one line of
// code and no test of behaviour notices it, so this one counts: the bytes
// allocated for one message, as a multiple of its size, for each kind of
// destination.
//
// A budget is what the route allocates today and a little over. Lower it
// when a copy is removed. Raising it is a decision about the memory a server
// needs, to be made with the numbers of BenchmarkSessions and not to get a
// change past this test.
func TestAMessageIsAllocatedWithinItsBudget(t *testing.T) {
	const (
		size     = 1 << 20
		messages = 8
	)
	// Measured: 1.1, 2.3 and between 7 and 9. A relayed message is allocated
	// once, to be read. An endpoint has that and the body it is posted,
	// which is written once where it is both encrypted and signed. An inbox
	// builds the JSON form, which quotes the message and varies with how
	// the collector falls.
	//
	// CI runs this with the race detector, which does not change the first
	// two: their buffers are made with their room and not grown into it,
	// because a build with the detector allocates twice for bytes.Buffer.Grow.
	// It does change the third, measured at 11 to 13 there, where the
	// standard library grows the buffers of the JSON form.
	inbox := 9.5
	if raceDetector {
		inbox = 14
	}
	budgets := []struct {
		route string
		times float64
	}{
		{"relay", 1.5},
		{"webhook", 2.75},
		{"inbox", inbox},
	}

	addr := startLoadTarget(t, 0)
	message := loadMessage(size)

	for _, budget := range budgets {
		t.Run(budget.route, func(t *testing.T) {
			rcpt := budget.route + "@" + loadDomain
			send := func() {
				t.Helper()
				code, err := sendOnce(addr, rcpt, message, true)
				if err != nil || code != 250 {
					t.Fatalf("the message was answered %d, %v", code, err)
				}
			}
			// Once before counting, for what is only allocated the first
			// time: connections kept open, buffers kept for reuse.
			send()

			var before, after runtime.MemStats
			runtime.ReadMemStats(&before)
			for range messages {
				send()
			}
			runtime.ReadMemStats(&after)

			times := float64(after.TotalAlloc-before.TotalAlloc) / messages / size
			t.Logf("%.2f times the message allocated for each one", times)
			if times > budget.times {
				t.Errorf("a message to %s allocated %.2f times its size, over its budget of %.2f",
					budget.route, times, budget.times)
			}
		})
	}
}
