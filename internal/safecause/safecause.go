// Package safecause names why storing inbox mail failed without repeating what
// the error says, which may quote a recipient.
package safecause

import (
	"context"
	"errors"
	"regexp"

	"github.com/mailvault/mailvault/domain/inbox"
)

// sqlState is the shape of a SQLSTATE code.
var sqlState = regexp.MustCompile(`^[0-9A-Z]{5}$`)

// Label classifies err for the log. Every label comes from a fixed
// vocabulary or is a SQLSTATE; none carries text from the error.
func Label(err error) string {
	var db interface{ SQLState() string }
	switch {
	case errors.Is(err, context.DeadlineExceeded):
		return "deadline_exceeded"
	case errors.Is(err, context.Canceled):
		return "canceled"
	case errors.Is(err, inbox.ErrInvalidDeposit):
		return "invalid_deposit"
	case errors.Is(err, inbox.ErrNotCiphertext):
		return "not_ciphertext"
	case errors.As(err, &db) && sqlState.MatchString(db.SQLState()):
		return "sqlstate_" + db.SQLState()
	default:
		return "other"
	}
}
