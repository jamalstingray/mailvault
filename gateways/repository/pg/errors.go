package pg

import (
	"errors"
	"strings"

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

// isUnreadableID reports whether err is Postgres refusing an id: 22P02 for
// text that is not a UUID, or 22021 for text it cannot even decode, a NUL or
// bytes that are not UTF-8.
//
// Every id in this schema is a UUID column, so a caller passing anything
// else — a path parameter, a ?domain= query value, a JSON field — makes
// Postgres refuse to parse it before the WHERE clause ever runs. Repositories
// map this to their package's not-found sentinel rather than letting it
// escape as an infrastructure error: a value that cannot name any row names
// no row this user owns, and the alternative is a 500 whose log line carries
// a string an unauthenticated caller chose. Both codes are needed. Matching
// 22P02 alone made "not-a-uuid" a 404 and the same id with a NUL in it a 500.
//
// Neither code says which parameter was refused, so use it only where an id
// is the one parameter that can hold such text. Where a statement also takes
// text the caller chose — a name, an address, a URL — that text must have
// been validated before it gets here (mailaddr.NormalizeLocalPart, the
// endpoint and inbox name rules, account.CreateKey) or made storable here
// (storableText), or a bad value there would be reported as a missing row.
func isUnreadableID(err error) bool {
	return isPgCode(err, invalidTextRepresentation, "") || isPgCode(err, characterNotInRepertoire, "")
}

// storableText returns s as Postgres can store it in a text column: without
// NULs, and with bytes that are not UTF-8 replaced by U+FFFD. It is for
// diagnostic text this server writes down about something else, such as why
// a delivery failed, where refusing the write over one byte of the reason
// would lose the fact being recorded. Never use it on a name or an address:
// those are refused, not altered.
func storableText(s string) string {
	return strings.ToValidUTF8(strings.ReplaceAll(s, "\x00", ""), "\uFFFD")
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
