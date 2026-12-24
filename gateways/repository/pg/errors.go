package pg

import (
	"errors"

	"github.com/jackc/pgx/v5/pgconn"
)

// PostgreSQL SQLSTATE codes this package maps onto domain sentinels.
const (
	uniqueViolation = "23505"
	// invalidTextRepresentation is what Postgres raises when a parameter
	// cannot be parsed as the column's type — in this schema, a caller
	// handing an id that is not a UUID.
	invalidTextRepresentation = "22P02"
	// characterNotInRepertoire is what Postgres raises for a text parameter
	// that is not valid in the database's encoding: a NUL, or invalid UTF-8.
	characterNotInRepertoire = "22021"
	// foreignKeyViolation is raised when a row references a parent that is
	// not there: here, an INSERT naming a domain deleted since the caller's
	// ownership check passed.
	foreignKeyViolation = "23503"
)

// isUniqueViolation reports whether err is a unique-constraint violation on
// the named constraint or index (any when constraint is "").
func isUniqueViolation(err error, constraint string) bool {
	return isPgCode(err, uniqueViolation, constraint)
}

// isInvalidTextRepresentation reports whether err is Postgres 22P02.
//
// Every id in this schema is a UUID column, so a caller passing a non-UUID
// string — a path parameter, a ?domain= query value, a JSON field — makes
// Postgres refuse to parse it before the WHERE clause ever runs. Repositories
// map this to their package's not-found sentinel rather than letting it
// escape as an infrastructure error: a value that cannot name any row names
// no row this user owns, and the alternative is a 500 whose log line carries
// a string an unauthenticated caller chose.
func isInvalidTextRepresentation(err error) bool {
	return isPgCode(err, invalidTextRepresentation, "")
}

// isUnreadableID reports whether err is Postgres refusing an id: 22P02 for text
// that is not a UUID, or 22021 for text it cannot even decode. Use it only
// where the id is the one parameter that can hold such text, or a bad value
// elsewhere would be reported as not found.
func isUnreadableID(err error) bool {
	return isInvalidTextRepresentation(err) || isPgCode(err, characterNotInRepertoire, "")
}

// isForeignKeyViolation reports whether err is Postgres 23503.
//
// It matters where an ownership check and the write it guards are two
// statements: the referenced row can be deleted in between, and the write
// then fails on the constraint instead of the check. That is still "the
// thing you named is not there", not a fault.
func isForeignKeyViolation(err error) bool {
	return isPgCode(err, foreignKeyViolation, "")
}

// isPgCode reports whether err carries the given SQLSTATE, optionally on a
// specific constraint or index name ("" matches any).
func isPgCode(err error, code, constraint string) bool {
	var pgErr *pgconn.PgError
	if !errors.As(err, &pgErr) || pgErr.Code != code {
		return false
	}
	return constraint == "" || pgErr.ConstraintName == constraint
}
