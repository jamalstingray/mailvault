package pg

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/mailvault/mailvault/domain/routing"
)

// RoutingRepository implements routing.Repository over PostgreSQL.
//
// Every method that takes a userID enforces ownership in SQL — either
// `WHERE user_id = $1` directly on domains, or a join on `domains.user_id`
// for addresses — and reports a mismatch as routing.ErrNotFound. The one
// exception is the ownership pre-check CreateAddress runs before its
// INSERT, since an INSERT has no WHERE clause of its own to carry it.
//
// Every id here is a UUID column, so a caller-supplied id that is not a UUID
// makes Postgres fail to parse the parameter (22P02) before any WHERE clause
// runs. Each method below maps that to routing.ErrNotFound alongside
// pgx.ErrNoRows: the two mean the same thing to a caller (no such row of
// yours), and leaving 22P02 unmapped turned a mistyped path parameter into a
// 500 whose log line echoed a string the caller chose.
type RoutingRepository struct {
	pool *pgxpool.Pool
}

// Compile-time proof that the gateway satisfies the domain's interface.
// Without this, a signature drift would only surface at the wiring site in
// app/api.
var _ routing.Repository = (*RoutingRepository)(nil)

// NewRoutingRepository builds the repository.
func NewRoutingRepository(pool *pgxpool.Pool) *RoutingRepository {
	return &RoutingRepository{pool: pool}
}

const domainColumns = `id::text, user_id::text, domain, verification_status, verification_token, verified_at,
	txt_checked_at, txt_missing_since, contested_until, created_at, updated_at`

func scanDomain(row pgx.Row) (routing.Domain, error) {
	var d routing.Domain
	err := row.Scan(&d.ID, &d.UserID, &d.Name, &d.Status, &d.VerificationToken, &d.VerifiedAt,
		&d.TXTCheckedAt, &d.TXTMissingSince, &d.ContestedUntil, &d.CreatedAt, &d.UpdatedAt)
	return d, err
}

const createDomainSQL = `
INSERT INTO domains (user_id, domain, verification_token)
VALUES ($1, $2, $3)
RETURNING ` + domainColumns

// CreateDomain registers name for userID.
//
// Only a violation of domains_user_id_domain_key — the same user claiming a
// domain they already hold — maps to routing.ErrDomainTaken. A claim by a
// *different* user succeeds: the domain column is deliberately not globally
// unique, because on an open-registration server that would let the first
// account to type a name lock out its real owner with no proof of anything.
// The global constraint applies only once a claim is verified, and
// SetDomainStatus is where it is enforced.
func (r *RoutingRepository) CreateDomain(ctx context.Context, userID, name, token string) (routing.Domain, error) {
	d, err := scanDomain(r.pool.QueryRow(ctx, createDomainSQL, userID, name, token))
	switch {
	case isUniqueViolation(err, "domains_user_id_domain_key"):
		return routing.Domain{}, routing.ErrDomainTaken
	case err != nil:
		return routing.Domain{}, fmt.Errorf("creating domain: %w", err)
	}
	return d, nil
}

const listDomainsSQL = `
SELECT ` + domainColumns + `
FROM domains
WHERE user_id = $1`

// listDomainsQuery writes the statement for q, the way listAddressesQuery
// does and for its reasons: only the conditions asked for, and (created_at,
// id) as the order a listing can be resumed in.
func listDomainsQuery(userID string, q routing.DomainQuery) (string, []any) {
	var sql strings.Builder
	sql.WriteString(listDomainsSQL)
	args := []any{userID}
	arg := func(v any) string {
		args = append(args, v)
		return "$" + strconv.Itoa(len(args))
	}

	if q.Name != nil {
		sql.WriteString(" AND domain = " + arg(*q.Name))
	}
	if q.After != nil {
		sql.WriteString(" AND (created_at, id) > (" + arg(q.After.CreatedAt) + "::timestamptz, " + arg(q.After.ID) + "::uuid)")
	}
	sql.WriteString(" ORDER BY created_at, id LIMIT " + arg(q.Limit))
	return sql.String(), args
}

// ListDomains returns the claims of userID that q selects: see
// routing.Repository.
func (r *RoutingRepository) ListDomains(ctx context.Context, userID string, q routing.DomainQuery) ([]routing.Domain, error) {
	// Without a limit this is every claim of a user who may have made any
	// number of them. No caller means that, so it is a bug to say so.
	if q.Limit <= 0 {
		return nil, fmt.Errorf("listing domains: limit must be positive, got %d", q.Limit)
	}

	sql, args := listDomainsQuery(userID, q)
	out, err := r.queryDomains(ctx, "listing domains", sql, args...)
	if isUnreadableID(err) {
		// A name or a cursor Postgres cannot read names nothing.
		return nil, nil
	}
	return out, err
}

const getDomainSQL = `
SELECT ` + domainColumns + `
FROM domains
WHERE user_id = $1 AND id = $2`

// GetDomain returns a single domain owned by userID, or ErrNotFound.
func (r *RoutingRepository) GetDomain(ctx context.Context, userID, id string) (routing.Domain, error) {
	d, err := scanDomain(r.pool.QueryRow(ctx, getDomainSQL, userID, id))
	switch {
	case errors.Is(err, pgx.ErrNoRows), isUnreadableID(err):
		return routing.Domain{}, routing.ErrNotFound
	case err != nil:
		return routing.Domain{}, fmt.Errorf("getting domain: %w", err)
	}
	return d, nil
}

const deleteDomainSQL = `DELETE FROM domains WHERE user_id = $1 AND id = $2`

// DeleteDomain removes a domain owned by userID, or reports ErrNotFound.
// Its addresses cascade away via the FK.
func (r *RoutingRepository) DeleteDomain(ctx context.Context, userID, id string) error {
	tag, err := r.pool.Exec(ctx, deleteDomainSQL, userID, id)
	switch {
	case isUnreadableID(err):
		return routing.ErrNotFound
	case err != nil:
		return fmt.Errorf("deleting domain: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return routing.ErrNotFound
	}
	return nil
}

const setDomainStatusSQL = `
UPDATE domains
SET verification_status = $2, verified_at = $3, updated_at = now()
WHERE id = $1`

// SetDomainStatus updates a domain's verification status. Callers reach
// this only after resolving the domain via GetDomain, so no ownership
// check is repeated here.
//
// Moving a row to 'verified' can fail on idx_domains_one_verified, the
// partial unique index that lets any number of accounts hold a *pending*
// claim on a domain but only one hold a verified one. That is the race two
// accounts publishing the same TXT record would otherwise win jointly, and
// it maps to routing.ErrDomainTaken so the use case can mark the losing
// claim failed rather than leaving it looking verified.
func (r *RoutingRepository) SetDomainStatus(ctx context.Context, id, status string, verifiedAt *time.Time) error {
	_, err := r.pool.Exec(ctx, setDomainStatusSQL, id, status, verifiedAt)
	switch {
	case isUniqueViolation(err, "idx_domains_one_verified"):
		return routing.ErrDomainTaken
	case isUnreadableID(err):
		return routing.ErrNotFound
	case err != nil:
		return fmt.Errorf("setting domain status: %w", err)
	}
	return nil
}

const userHostsDomainSQL = `SELECT EXISTS(SELECT 1 FROM domains WHERE user_id = $1 AND domain = $2)`

// UserHostsDomain reports whether userID owns a domain named name.
func (r *RoutingRepository) UserHostsDomain(ctx context.Context, userID, name string) (bool, error) {
	var hosts bool
	if err := r.pool.QueryRow(ctx, userHostsDomainSQL, userID, name).Scan(&hosts); err != nil {
		return false, fmt.Errorf("checking domain ownership: %w", err)
	}
	return hosts, nil
}

// addressEndpointsSelect is aggregated on every address read so an Address is
// never returned with a stale or missing endpoint list. It is a correlated
// subquery against the "a" alias every query below uses for addresses.
const addressEndpointsSelect = `COALESCE((
	SELECT array_agg(ae.endpoint_id::text ORDER BY ae.endpoint_id)
	FROM address_endpoints ae WHERE ae.address_id = a.id
), '{}'::text[])`

const addressColumns = `a.id::text, a.domain_id::text, d.domain, a.local_part, a.destinations, ` +
	addressEndpointsSelect + `, a.inbox_id::text, a.enabled, a.config_version, a.created_at, a.updated_at`

func scanAddress(row pgx.Row) (routing.Address, error) {
	var a routing.Address
	err := row.Scan(&a.ID, &a.DomainID, &a.Domain, &a.LocalPart, &a.Destinations, &a.EndpointIDs, &a.InboxID, &a.Enabled, &a.Version, &a.CreatedAt, &a.UpdatedAt)
	return a, err
}

const domainOwnerNameSQL = `SELECT domain FROM domains WHERE id = $1 AND user_id = $2`

// emptyIfNil turns a nil slice into an empty one. addresses.destinations is
// NOT NULL with no default: a nil Go slice encodes as SQL NULL rather than
// '{}', and a nil destinations slice is now a legitimate value — an
// endpoint-only address — rather than something validateDestinations always
// ruled out before endpoints existed.
func emptyIfNil(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

const insertAddressSQL = `
INSERT INTO addresses (domain_id, local_part, destinations)
VALUES ($1, $2, $3)
RETURNING id::text`

// attachEndpoints replaces addressID's endpoint attachments wholesale, as
// part of the caller's transaction. It checks that every id in endpointIDs
// belongs to userID; an endpoint that does not is refused for the whole
// transaction rather than silently skipped — dropping it would leave the
// caller believing mail goes somewhere it does not.
//
// This is the only place an address's endpoint set is written. The endpoint
// API deliberately offers no second entry point: the set has to be written
// inside the same transaction as the address row, because "an address must
// have at least one sink" spans both tables (see routing.ErrNoSinks and the
// 000002 migration's comment), and a second implementation of this ownership
// check with no caller would only be a second thing to get wrong.
func attachEndpoints(ctx context.Context, tx pgx.Tx, addressID, userID string, endpointIDs []string) error {
	if _, err := tx.Exec(ctx, `DELETE FROM address_endpoints WHERE address_id = $1`, addressID); err != nil {
		return fmt.Errorf("clearing address endpoints: %w", err)
	}

	const insertAddressEndpointSQL = `
	INSERT INTO address_endpoints (address_id, endpoint_id)
	SELECT $1, $2 WHERE EXISTS (SELECT 1 FROM endpoints WHERE id = $2 AND user_id = $3)`
	for _, id := range endpointIDs {
		tag, err := tx.Exec(ctx, insertAddressEndpointSQL, addressID, id, userID)
		switch {
		case isUnreadableID(err):
			return routing.ErrNotFound
		case err != nil:
			return fmt.Errorf("attaching endpoint: %w", err)
		}
		if tag.RowsAffected() == 0 {
			return routing.ErrNotFound
		}
	}
	return nil
}

// setInbox writes addressID's inbox, nil detaching it, as part of the caller's
// transaction. The foreign key would accept any user's inbox, so ownership is
// checked in the same statement: an inbox that is not userID's is refused for
// the whole transaction. The caller has already established that addressID is
// userID's.
func setInbox(ctx context.Context, tx pgx.Tx, addressID, userID string, inboxID *string) error {
	const setAddressInboxSQL = `
	UPDATE addresses SET inbox_id = $2
	WHERE id = $1
	  AND ($2::uuid IS NULL OR EXISTS (SELECT 1 FROM inboxes WHERE id = $2 AND user_id = $3))`
	tag, err := tx.Exec(ctx, setAddressInboxSQL, addressID, inboxID, userID)
	switch {
	case isUnreadableID(err):
		return routing.ErrNotFound
	case isForeignKeyViolation(err):
		// The inbox was deleted between the ownership check and the write.
		return routing.ErrNotFound
	case err != nil:
		return fmt.Errorf("setting address inbox: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return routing.ErrNotFound
	}
	return nil
}

// CreateAddress adds an alias (localPart non-nil) or catch-all (localPart
// nil) under domainID, and attaches endpointIDs and inboxID to it. The whole
// operation is one transaction: the row and its sinks must never be observed
// half-written.
//
// The domain ownership check is the one place it is done separately from
// the main query: an INSERT has no WHERE clause of its own to carry
// `domains.user_id = $1`, so a plain SELECT confirms domainID belongs to
// userID before the insert runs, and doubles as the source of the domain
// name for Address.Domain.
func (r *RoutingRepository) CreateAddress(ctx context.Context, userID, domainID string, localPart *string, destinations, endpointIDs []string, inboxID *string) (routing.Address, error) {
	tx, err := r.pool.Begin(ctx)
	if err != nil {
		return routing.Address{}, fmt.Errorf("beginning address transaction: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	var domainName string
	err = tx.QueryRow(ctx, domainOwnerNameSQL, domainID, userID).Scan(&domainName)
	switch {
	case errors.Is(err, pgx.ErrNoRows), isUnreadableID(err):
		return routing.Address{}, routing.ErrNotFound
	case err != nil:
		return routing.Address{}, fmt.Errorf("checking domain ownership: %w", err)
	}

	var addressID string
	err = tx.QueryRow(ctx, insertAddressSQL, domainID, localPart, emptyIfNil(destinations)).Scan(&addressID)
	switch {
	case isUniqueViolation(err, "addresses_domain_id_local_part_key"), isUniqueViolation(err, "idx_addresses_one_catch_all"):
		return routing.Address{}, routing.ErrAddressTaken
	case isForeignKeyViolation(err):
		// The domain was deleted between the ownership check above and this
		// insert. The caller named a domain that is gone, not a duplicate.
		return routing.Address{}, routing.ErrNotFound
	case err != nil:
		return routing.Address{}, fmt.Errorf("creating address: %w", err)
	}

	if err := attachEndpoints(ctx, tx, addressID, userID, endpointIDs); err != nil {
		return routing.Address{}, err
	}
	if err := setInbox(ctx, tx, addressID, userID, inboxID); err != nil {
		return routing.Address{}, err
	}

	a, err := scanAddress(tx.QueryRow(ctx, getAddressSQL, userID, addressID))
	if err != nil {
		return routing.Address{}, fmt.Errorf("reading created address: %w", err)
	}

	if err := tx.Commit(ctx); err != nil {
		return routing.Address{}, fmt.Errorf("committing address transaction: %w", err)
	}
	return a, nil
}

const listAddressesSQL = `
SELECT ` + addressColumns + `
FROM addresses a
JOIN domains d ON d.id = a.domain_id
WHERE d.user_id = $1`

// listAddressesQuery writes the statement for q. Only the conditions q asks
// for are written, each against a numbered parameter, so the planner sees
// the query that was asked: a lookup of one alias is an index probe on
// (domain_id, local_part), which a statement carrying every optional
// condition behind "$n IS NULL OR ..." would not reliably be.
//
// The order is (created_at, id). created_at alone does not order a table
// whose rows can share one, and the row comparison against q.After resumes
// strictly after that place whether or not a row still sits on it.
func listAddressesQuery(userID string, q routing.AddressQuery) (string, []any) {
	var sql strings.Builder
	sql.WriteString(listAddressesSQL)
	args := []any{userID}
	arg := func(v any) string {
		args = append(args, v)
		return "$" + strconv.Itoa(len(args))
	}

	if q.DomainID != nil {
		sql.WriteString(" AND a.domain_id = " + arg(*q.DomainID))
	}
	if q.LocalPart != nil {
		sql.WriteString(" AND a.local_part = " + arg(*q.LocalPart))
	}
	if q.CatchAll != nil {
		if *q.CatchAll {
			sql.WriteString(" AND a.local_part IS NULL")
		} else {
			sql.WriteString(" AND a.local_part IS NOT NULL")
		}
	}
	if q.After != nil {
		sql.WriteString(" AND (a.created_at, a.id) > (" + arg(q.After.CreatedAt) + "::timestamptz, " + arg(q.After.ID) + "::uuid)")
	}
	sql.WriteString(" ORDER BY a.created_at, a.id LIMIT " + arg(q.Limit))
	return sql.String(), args
}

// ListAddresses returns the addresses of userID that q selects: see
// routing.Repository.
func (r *RoutingRepository) ListAddresses(ctx context.Context, userID string, q routing.AddressQuery) ([]routing.Address, error) {
	// Without a limit this is the whole table of a user who may own any
	// number of addresses. No caller means that, so it is a bug to say so.
	if q.Limit <= 0 {
		return nil, fmt.Errorf("listing addresses: limit must be positive, got %d", q.Limit)
	}

	sql, args := listAddressesQuery(userID, q)
	rows, err := r.pool.Query(ctx, sql, args...)
	switch {
	case isUnreadableID(err):
		return nil, routing.ErrNotFound
	case err != nil:
		return nil, fmt.Errorf("listing addresses: %w", err)
	}
	defer rows.Close()

	var out []routing.Address
	for rows.Next() {
		a, err := scanAddress(rows)
		if err != nil {
			return nil, fmt.Errorf("scanning address: %w", err)
		}
		out = append(out, a)
	}
	// pgxpool.Query defers the round trip, so a 22P02 on a caller-supplied
	// id surfaces here rather than from Query above — both paths are
	// checked, because which one reports it is an implementation detail of
	// the driver, not a property worth depending on.
	err = rows.Err()
	switch {
	case isUnreadableID(err):
		return nil, routing.ErrNotFound
	case err != nil:
		return nil, fmt.Errorf("listing addresses: %w", err)
	}
	return out, nil
}

const getAddressSQL = `
SELECT ` + addressColumns + `
FROM addresses a
JOIN domains d ON d.id = a.domain_id
WHERE d.user_id = $1 AND a.id = $2`

// GetAddress returns a single address owned (via its domain) by userID, or
// ErrNotFound.
func (r *RoutingRepository) GetAddress(ctx context.Context, userID, id string) (routing.Address, error) {
	a, err := scanAddress(r.pool.QueryRow(ctx, getAddressSQL, userID, id))
	switch {
	case errors.Is(err, pgx.ErrNoRows), isUnreadableID(err):
		return routing.Address{}, routing.ErrNotFound
	case err != nil:
		return routing.Address{}, fmt.Errorf("getting address: %w", err)
	}
	return a, nil
}

// The version is checked by the statement that advances it, and that
// statement runs first: it takes the row lock every other edit to this
// address needs, so the endpoint and inbox writes that follow in the same
// transaction are covered by the same check. An edit that waited for the
// lock re-evaluates the WHERE against the committed row and matches nothing.
const updateAddressSQL = `
UPDATE addresses a
SET destinations = $3, enabled = $4, config_version = a.config_version + 1, updated_at = now()
FROM domains d
WHERE a.domain_id = d.id AND d.user_id = $1 AND a.id = $2
  AND ($5::bigint = 0 OR a.config_version = $5)`

const addressExistsSQL = `
SELECT EXISTS (
    SELECT 1 FROM addresses a JOIN domains d ON d.id = a.domain_id
    WHERE d.user_id = $1 AND a.id = $2)`

// UpdateAddress replaces id's destinations, endpoint attachments, inbox and
// enabled flag, provided it is owned (via its domain) by userID. Like CreateAddress,
// the row update and the sink replacements happen in one transaction. With
// ifVersion set, the address must also still be at that version, or the
// result is ErrVersionMismatch and nothing is written.
func (r *RoutingRepository) UpdateAddress(ctx context.Context, userID, id string, destinations, endpointIDs []string, inboxID *string, enabled bool, ifVersion int64) (routing.Address, error) {
	tx, err := r.pool.Begin(ctx)
	if err != nil {
		return routing.Address{}, fmt.Errorf("beginning address transaction: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	tag, err := tx.Exec(ctx, updateAddressSQL, userID, id, emptyIfNil(destinations), enabled, ifVersion)
	switch {
	case isUnreadableID(err):
		return routing.Address{}, routing.ErrNotFound
	case err != nil:
		return routing.Address{}, fmt.Errorf("updating address: %w", err)
	}
	if tag.RowsAffected() == 0 {
		if ifVersion == 0 {
			return routing.Address{}, routing.ErrNotFound
		}
		// Nothing was written. This read only tells a version that moved
		// on from an address that is missing or someone else's.
		var exists bool
		if err := tx.QueryRow(ctx, addressExistsSQL, userID, id).Scan(&exists); err != nil {
			return routing.Address{}, fmt.Errorf("updating address: %w", err)
		}
		if exists {
			return routing.Address{}, routing.ErrVersionMismatch
		}
		return routing.Address{}, routing.ErrNotFound
	}

	if err := attachEndpoints(ctx, tx, id, userID, endpointIDs); err != nil {
		return routing.Address{}, err
	}
	if err := setInbox(ctx, tx, id, userID, inboxID); err != nil {
		return routing.Address{}, err
	}

	a, err := scanAddress(tx.QueryRow(ctx, getAddressSQL, userID, id))
	if err != nil {
		return routing.Address{}, fmt.Errorf("reading updated address: %w", err)
	}

	if err := tx.Commit(ctx); err != nil {
		return routing.Address{}, fmt.Errorf("committing address transaction: %w", err)
	}
	return a, nil
}

const deleteAddressSQL = `
DELETE FROM addresses a
USING domains d
WHERE a.domain_id = d.id AND d.user_id = $1 AND a.id = $2`

// DeleteAddress removes id, provided it is owned (via its domain) by
// userID, or reports ErrNotFound.
func (r *RoutingRepository) DeleteAddress(ctx context.Context, userID, id string) error {
	tag, err := r.pool.Exec(ctx, deleteAddressSQL, userID, id)
	switch {
	case isUnreadableID(err):
		return routing.ErrNotFound
	case err != nil:
		return fmt.Errorf("deleting address: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return routing.ErrNotFound
	}
	return nil
}
