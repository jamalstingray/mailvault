package pg

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/mailvault/mailvault/domain/routing"
)

const verifiedDomainSQL = `
SELECT ` + domainColumns + `
FROM domains
WHERE domain = $1 AND verification_status = 'verified'`

// VerifiedDomain returns the claim that holds name, or ErrNotFound.
// idx_domains_one_verified makes it at most one.
func (r *RoutingRepository) VerifiedDomain(ctx context.Context, name string) (routing.Domain, error) {
	d, err := scanDomain(r.pool.QueryRow(ctx, verifiedDomainSQL, name))
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		return routing.Domain{}, routing.ErrNotFound
	case err != nil:
		return routing.Domain{}, fmt.Errorf("getting the verified claim on a domain: %w", err)
	}
	return d, nil
}

// updated_at is left alone: it says when the claim last changed, and a
// look that found the record where it was has changed nothing.
const recordTXTCheckSQL = `
UPDATE domains
SET txt_checked_at    = $3,
    txt_missing_since = CASE WHEN $2::boolean THEN NULL ELSE COALESCE(txt_missing_since, $3) END,
    contested_until   = CASE WHEN $2::boolean THEN NULL ELSE contested_until END
WHERE id = $1`

// RecordTXTCheck records an answer about a claim's TXT record: see
// routing.Repository.
func (r *RoutingRepository) RecordTXTCheck(ctx context.Context, id string, present bool, at time.Time) error {
	tag, err := r.pool.Exec(ctx, recordTXTCheckSQL, id, present, at)
	switch {
	case isUnreadableID(err):
		return routing.ErrNotFound
	case err != nil:
		return fmt.Errorf("recording a look at a domain's record: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return routing.ErrNotFound
	}
	return nil
}

// COALESCE keeps the window a first request opened: asking again must not
// push its end back, or a contest could be kept open for ever.
const openContestSQL = `
UPDATE domains
SET contested_until   = COALESCE(contested_until, $2),
    txt_missing_since = COALESCE(txt_missing_since, $3),
    txt_checked_at    = $3,
    updated_at        = now()
WHERE id = $1 AND verification_status = 'verified'
RETURNING contested_until`

// OpenContest marks the verified claim id as contested: see
// routing.Repository. A claim that does not hold its domain is ErrNotFound.
func (r *RoutingRepository) OpenContest(ctx context.Context, id string, until, at time.Time) (time.Time, error) {
	var inForce time.Time
	err := r.pool.QueryRow(ctx, openContestSQL, id, until, at).Scan(&inForce)
	switch {
	case errors.Is(err, pgx.ErrNoRows), isUnreadableID(err):
		return time.Time{}, routing.ErrNotFound
	case err != nil:
		return time.Time{}, fmt.Errorf("opening a contest: %w", err)
	}
	return inForce, nil
}

const closeContestSQL = `UPDATE domains SET contested_until = NULL, updated_at = now() WHERE id = $1`

// CloseContest ends a contest without moving the domain.
func (r *RoutingRepository) CloseContest(ctx context.Context, id string) error {
	if _, err := r.pool.Exec(ctx, closeContestSQL, id); err != nil {
		return fmt.Errorf("closing a contest: %w", err)
	}
	return nil
}

// The holder steps down only if it is still what the caller saw: verified,
// contested, and past the end of its window. A holder whose record was found
// again in the meantime has no contest left, and matches nothing.
const stepDownSQL = `
UPDATE domains
SET verification_status = 'superseded', verified_at = NULL, contested_until = NULL, updated_at = now()
WHERE id = $1 AND verification_status = 'verified'
  AND contested_until IS NOT NULL AND contested_until <= $2
RETURNING domain`

const takeOverSQL = `
UPDATE domains
SET verification_status = 'verified', verified_at = $2, txt_checked_at = $2,
    txt_missing_since = NULL, contested_until = NULL, updated_at = now()
WHERE id = $1 AND domain = $3 AND verification_status <> 'verified'`

// SupersedeDomain moves the verified claim from holderID to claimantID: see
// routing.Repository.
//
// It is two writes in one transaction, in this order, because
// idx_domains_one_verified is checked row by row: the claimant can only
// become verified once the holder no longer is. Either both happen or
// neither does, so the domain is never left with two holders or with none
// by a failure half way.
func (r *RoutingRepository) SupersedeDomain(ctx context.Context, holderID, claimantID string, at time.Time) error {
	tx, err := r.pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("superseding a domain: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	var name string
	err = tx.QueryRow(ctx, stepDownSQL, holderID, at).Scan(&name)
	switch {
	case errors.Is(err, pgx.ErrNoRows), isUnreadableID(err):
		return routing.ErrDomainTaken
	case err != nil:
		return fmt.Errorf("superseding a domain: %w", err)
	}

	tag, err := tx.Exec(ctx, takeOverSQL, claimantID, at, name)
	switch {
	case isUniqueViolation(err, "idx_domains_one_verified"), isUnreadableID(err):
		return routing.ErrDomainTaken
	case err != nil:
		return fmt.Errorf("superseding a domain: %w", err)
	}
	if tag.RowsAffected() == 0 {
		// The claim was deleted, or is for another name. The holder keeps
		// the domain: the rollback undoes its stepping down.
		return routing.ErrDomainTaken
	}

	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("superseding a domain: %w", err)
	}
	return nil
}

// Contests that have run their window come first: mail is being held for
// them. The rest are in no particular order, so that claims whose lookup
// keeps failing, which stay due, cannot fill every batch and keep the
// others from ever being looked at.
const domainsToRecheckSQL = `
SELECT ` + domainColumns + `
FROM domains
WHERE verification_status = 'verified'
  AND (txt_checked_at IS NULL OR txt_checked_at < $1
       OR (contested_until IS NOT NULL AND contested_until <= $2))
ORDER BY (contested_until IS NOT NULL AND contested_until <= $2) DESC, random()
LIMIT $3`

// DomainsToRecheck returns the verified claims that are due a look: see
// routing.Repository.
func (r *RoutingRepository) DomainsToRecheck(ctx context.Context, checkedBefore, now time.Time, limit int) ([]routing.Domain, error) {
	return r.queryDomains(ctx, "listing domains to recheck", domainsToRecheckSQL, checkedBefore, now, limit)
}

const domainClaimantsSQL = `
SELECT ` + domainColumns + `
FROM domains
WHERE domain = $1 AND verification_status <> 'verified'
ORDER BY created_at, id
LIMIT $2`

// DomainClaimants returns the claims on name that do not hold it, oldest
// first.
func (r *RoutingRepository) DomainClaimants(ctx context.Context, name string, limit int) ([]routing.Domain, error) {
	return r.queryDomains(ctx, "listing a domain's claimants", domainClaimantsSQL, name, limit)
}

func (r *RoutingRepository) queryDomains(ctx context.Context, doing, sql string, args ...any) ([]routing.Domain, error) {
	rows, err := r.pool.Query(ctx, sql, args...)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", doing, err)
	}
	defer rows.Close()

	var out []routing.Domain
	for rows.Next() {
		d, err := scanDomain(rows)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", doing, err)
		}
		out = append(out, d)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("%s: %w", doing, err)
	}
	return out, nil
}
