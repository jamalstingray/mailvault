package safecause

import (
	"context"
	"errors"
	"fmt"
	"testing"

	"github.com/mailvault/mailvault/domain/inbox"
	"github.com/stretchr/testify/assert"
)

// sqlStateError stands in for a database error, which reports its SQLSTATE.
type sqlStateError struct{ code string }

func (e sqlStateError) Error() string    { return "ERROR: detail for user@example.com" }
func (e sqlStateError) SQLState() string { return e.code }

func TestLabel(t *testing.T) {
	wrap := func(err error) error { return fmt.Errorf("storing for user@example.com: %w", err) }

	for _, tc := range []struct {
		name string
		err  error
		want string
	}{
		{"deadline", wrap(context.DeadlineExceeded), "deadline_exceeded"},
		{"canceled", wrap(context.Canceled), "canceled"},
		{"invalid deposit", wrap(inbox.ErrInvalidDeposit), "invalid_deposit"},
		{"not ciphertext", wrap(inbox.ErrNotCiphertext), "not_ciphertext"},
		{"sqlstate", wrap(sqlStateError{code: "57P01"}), "sqlstate_57P01"},
		{"sqlstate that is an address", wrap(sqlStateError{code: "user@example.com"}), "other"},
		{"sqlstate of five other characters", wrap(sqlStateError{code: "a@b.c"}), "other"},
		{"sqlstate too long", wrap(sqlStateError{code: "57P011"}), "other"},
		{"unknown", errors.New("boom user@example.com"), "other"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, Label(tc.err))
		})
	}
}
