package forward

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// threeInboxes and threeEndpoints are one message for three targets of the
// same transport, so a batch can come back mixed.
func threeInboxes() []Route {
	var routes []Route
	for i, id := range []string{"in-1", "in-2", "in-3"} {
		routes = append(routes, Route{
			AddressID: "addr-" + id, Recipient: "r" + string(rune('1'+i)) + "@example.com",
			Inbox: &Inbox{ID: id, AgeRecipient: "age1test"},
		})
	}
	return routes
}

func threeEndpoints() []Route {
	return []Route{{
		AddressID: "addr-1", Recipient: "hi@example.com",
		Endpoints: []Endpoint{
			{ID: "ep-1", URL: "https://one.test", Format: "json"},
			{ID: "ep-2", URL: "https://two.test", Format: "json"},
			{ID: "ep-3", URL: "https://three.test", Format: "json"},
		},
	}}
}

// A batch of outcomes from one transport collapses to one answer for the
// sender, by one rule, and the rule is the same for inboxes and endpoints:
// a permanent failure anywhere is permanent, because a retry could only
// repeat it while duplicating what succeeded; otherwise any failure defers.
// An error that does not say which it is defers too: the transport may
// simply not have reached the target.
func TestDeliver_ABatchOfOutcomesCollapsesTheSameWayForInboxesAndEndpoints(t *testing.T) {
	temporary := &PostError{Status: 503, Permanent: false}
	permanent := &PostError{Status: 410, Permanent: true}
	unclassified := errors.New("connection reset")

	batches := []struct {
		name     string
		outcomes [3]error
		want     error
	}{
		{"every target served", [3]error{nil, nil, nil}, nil},
		{"one deferred", [3]error{nil, temporary, nil}, ErrPostTemporary},
		{"one refused for good", [3]error{nil, permanent, nil}, ErrPostPermanent},
		{"deferred, then refused for good", [3]error{temporary, permanent, nil}, ErrPostPermanent},
		{"refused for good, then deferred", [3]error{permanent, temporary, nil}, ErrPostPermanent},
		{"all deferred", [3]error{temporary, temporary, temporary}, ErrPostTemporary},
		{"all refused for good", [3]error{permanent, permanent, permanent}, ErrPostPermanent},
		{"an error that does not say defers", [3]error{nil, unclassified, nil}, ErrPostTemporary},
		{"an error that does not say, beside a permanent one", [3]error{unclassified, nil, permanent}, ErrPostPermanent},
	}

	transports := map[string]func(outcomes [3]error) (*UseCase, []Route, *fakeRelay){
		"inboxes": func(outcomes [3]error) (*UseCase, []Route, *fakeRelay) {
			relay := newFakeRelay()
			depositor := &fakeDepositor{results: map[string]error{"in-1": outcomes[0], "in-2": outcomes[1], "in-3": outcomes[2]}}
			return newUCWithDepositor(relay, nil, depositor), threeInboxes(), relay
		},
		"endpoints": func(outcomes [3]error) (*UseCase, []Route, *fakeRelay) {
			relay := newFakeRelay()
			poster := &fakePoster{results: map[string]error{"ep-1": outcomes[0], "ep-2": outcomes[1], "ep-3": outcomes[2]}}
			return newUC(relay, poster), threeEndpoints(), relay
		},
	}

	for _, b := range batches {
		for transport, build := range transports {
			t.Run(b.name+"/"+transport, func(t *testing.T) {
				uc, routes, _ := build(b.outcomes)

				err := uc.Deliver(context.Background(), routes, rawMsg, env())

				if b.want == nil {
					require.NoError(t, err)
					return
				}
				require.ErrorIs(t, err, b.want)
				other := ErrPostPermanent
				if b.want == ErrPostPermanent {
					other = ErrPostTemporary
				}
				assert.NotErrorIs(t, err, other, "one answer, not both")
			})
		}
	}
}

// What is logged about a failed outcome is each transport's own: an inbox
// says whether the sender will retry, an endpoint says the status it
// answered. Neither says who the mail was for.
func TestDeliver_EachTransportLogsItsOwnFailedOutcomes(t *testing.T) {
	logged := func(build func(log *slog.Logger) (*UseCase, []Route)) []string {
		var buf bytes.Buffer
		uc, routes := build(slog.New(slog.NewTextHandler(&buf, nil)))
		_ = uc.Deliver(context.Background(), routes, rawMsg, env())

		assert.NotContains(t, buf.String(), "@example.com", "no recipient in a log line")
		var lines []string
		for _, line := range strings.Split(strings.TrimSpace(buf.String()), "\n") {
			if strings.Contains(line, "outcome failed") {
				lines = append(lines, line[strings.Index(line, "msg="):])
			}
		}
		return lines
	}

	t.Run("inboxes", func(t *testing.T) {
		lines := logged(func(log *slog.Logger) (*UseCase, []Route) {
			depositor := &fakeDepositor{results: map[string]error{
				"in-1": &PostError{Permanent: true},
				"in-2": &PostError{Permanent: false},
				"in-3": errors.New("connection reset"),
			}}
			return New(&fakeRepo{}, newFakeRelay(), nil, depositor, Config{Hostname: "mx.test"}, log), threeInboxes()
		})

		assert.Equal(t, []string{
			`msg="inbox outcome failed" inbox_id=in-1 permanent=true`,
			`msg="inbox outcome failed" inbox_id=in-2 permanent=false`,
			`msg="inbox outcome failed" inbox_id=in-3 permanent=false`,
		}, lines)
	})

	t.Run("endpoints", func(t *testing.T) {
		lines := logged(func(log *slog.Logger) (*UseCase, []Route) {
			poster := &fakePoster{results: map[string]error{
				"ep-1": &PostError{Status: 410, Permanent: true},
				"ep-2": &PostError{Status: 503, Permanent: false},
				"ep-3": errors.New("connection reset"),
			}}
			return New(&fakeRepo{}, newFakeRelay(), poster, nil, Config{Hostname: "mx.test"}, log), threeEndpoints()
		})

		assert.Equal(t, []string{
			`msg="endpoint outcome failed" endpoint_id=ep-1 status=410`,
			`msg="endpoint outcome failed" endpoint_id=ep-2 status=503`,
			`msg="endpoint outcome failed" endpoint_id=ep-3`,
		}, lines)
	})
}
