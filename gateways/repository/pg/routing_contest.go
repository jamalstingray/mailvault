package pg

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"slices"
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

// An answer is written only if no later one has been: DNS answers come back
// in any order, and the one asked for first must not undo what the one asked
// for last found. The second column tells a refusal from a claim that is
// not there.
//
// updated_at is left alone: it says when the claim last changed, and a
// look that found the record where it was has changed nothing.
const recordTXTCheckSQL = `
WITH recorded AS (
    UPDATE domains
    SET txt_checked_at    = $3,
        txt_missing_since = CASE WHEN $2::boolean THEN NULL ELSE COALESCE(txt_missing_since, $3) END,
        contested_until   = CASE WHEN $2::boolean THEN NULL ELSE contested_until END
    WHERE id = $1 AND (txt_checked_at IS NULL OR txt_checked_at <= $3)
    RETURNING id
)
SELECT EXISTS (SELECT 1 FROM recorded), EXISTS (SELECT 1 FROM domains WHERE id = $1)`

// RecordTXTCheck records an answer about a claim's TXT record: see
// routing.Repository.
func (r *RoutingRepository) RecordTXTCheck(ctx context.Context, id string, present bool, at time.Time) error {
	var recorded, exists bool
	err := r.pool.QueryRow(ctx, recordTXTCheckSQL, id, present, at).Scan(&recorded, &exists)
	switch {
	case isUnreadableID(err):
		return routing.ErrNotFound
	case err != nil:
		return fmt.Errorf("recording a look at a domain's record: %w", err)
	case recorded:
		return nil
	case exists:
		return routing.ErrOutdated
	}
	return routing.ErrNotFound
}

// COALESCE keeps the window a first request opened: asking again must not
// push its end back, or a contest could be kept open for ever.
//
// A contest is opened only on an answer at least as late as the last one
// recorded: the holder's record may have been found since this answer said
// it was gone. Joining a contest that is already open changes nothing about
// it, so that needs no such check, and GREATEST keeps a late answer from
// moving the date of the last look back.
const openContestSQL = `
WITH opened AS (
    UPDATE domains
    SET contested_until   = COALESCE(contested_until, $2),
        txt_missing_since = COALESCE(txt_missing_since, $3),
        txt_checked_at    = GREATEST(txt_checked_at, $3),
        updated_at        = now()
    WHERE id = $1 AND verification_status = 'verified'
      AND (contested_until IS NOT NULL OR txt_checked_at IS NULL OR txt_checked_at <= $3)
    RETURNING contested_until
)
SELECT (SELECT contested_until FROM opened),
       EXISTS (SELECT 1 FROM domains WHERE id = $1 AND verification_status = 'verified')`

// OpenContest marks the verified claim id as contested: see
// routing.Repository. A claim that does not hold its domain is ErrNotFound.
func (r *RoutingRepository) OpenContest(ctx context.Context, id string, until, at time.Time) (time.Time, error) {
	var (
		inForce *time.Time
		holds   bool
	)
	err := r.pool.QueryRow(ctx, openContestSQL, id, until, at).Scan(&inForce, &holds)
	switch {
	case isUnreadableID(err):
		return time.Time{}, routing.ErrNotFound
	case err != nil:
		return time.Time{}, fmt.Errorf("opening a contest: %w", err)
	case inForce != nil:
		return *inForce, nil
	case holds:
		return time.Time{}, routing.ErrOutdated
	}
	return time.Time{}, routing.ErrNotFound
}

// The contest is named by when it ends, which no two contests on a claim
// share: closing by id alone would close whichever contest the claim is in
// by the time the statement runs, and that may be one opened after the look
// this was decided on.
const closeContestSQL = `
UPDATE domains SET contested_until = NULL, updated_at = now()
WHERE id = $1 AND contested_until = $2`

// CloseContest ends the contest on id that runs until until, without moving
// the domain: see routing.Repository.
func (r *RoutingRepository) CloseContest(ctx context.Context, id string, until time.Time) error {
	tag, err := r.pool.Exec(ctx, closeContestSQL, id, until)
	switch {
	case isUnreadableID(err):
		return routing.ErrOutdated
	case err != nil:
		return fmt.Errorf("closing a contest: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return routing.ErrOutdated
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

// Two draws, each with its own share of the batch and each in random order.
// One list ordered "ended contests first" would let whichever kind is
// plentiful fill every batch: a claim whose lookup fails stays due, so
// someone who controls the DNS of enough domains could keep the other kind
// from ever being looked at. Random within each, for the same reason: the
// rows that keep failing cannot be the only ones that are ever drawn.
const domainsToRecheckSQL = `
(SELECT ` + domainColumns + `
 FROM domains
 WHERE verification_status = 'verified'
   AND contested_until IS NOT NULL AND contested_until <= $2
 ORDER BY random()
 LIMIT $3)
UNION ALL
(SELECT ` + domainColumns + `
 FROM domains
 WHERE verification_status = 'verified'
   AND (contested_until IS NULL OR contested_until > $2)
   AND (txt_checked_at IS NULL OR txt_checked_at < $1)
 ORDER BY random()
 LIMIT $4)`

// DomainsToRecheck returns the verified claims that are due a look: see
// routing.Repository. The contests that have ended come first in the
// result, because mail is being held for them.
func (r *RoutingRepository) DomainsToRecheck(ctx context.Context, checkedBefore, now time.Time, limit int) ([]routing.Domain, error) {
	// The odd one out goes to the contests.
	ended, stale := (limit+1)/2, limit/2
	due, err := r.queryDomains(ctx, "listing domains to recheck", domainsToRecheckSQL, checkedBefore, now, ended, stale)
	if err != nil {
		return nil, err
	}
	// UNION ALL promises no order between its two halves.
	slices.SortStableFunc(due, func(a, b routing.Domain) int {
		return cmp.Compare(boolRank(b.ContestedUntil != nil), boolRank(a.ContestedUntil != nil))
	})
	return due, nil
}

const overdueContestsSQL = `
SELECT count(*), min(contested_until)
FROM domains
WHERE verification_status = 'verified'
  AND contested_until IS NOT NULL AND contested_until <= $1`

// OverdueContests counts the contests still open past the end of their
// window: see routing.Repository.
func (r *RoutingRepository) OverdueContests(ctx context.Context, now time.Time) (int, time.Time, error) {
	var (
		n      int
		oldest *time.Time
	)
	if err := r.pool.QueryRow(ctx, overdueContestsSQL, now).Scan(&n, &oldest); err != nil {
		return 0, time.Time{}, fmt.Errorf("counting overdue contests: %w", err)
	}
	if oldest == nil {
		return 0, time.Time{}, nil
	}
	return n, *oldest, nil
}

func boolRank(b bool) int {
	if b {
		return 1
	}
	return 0
}

const claimantWithRecordSQL = `
SELECT ` + domainColumns + `
FROM domains
WHERE domain = $1 AND verification_status <> 'verified' AND verification_token = ANY($2)
ORDER BY created_at, id
LIMIT 1`

// ClaimantWithRecord returns the oldest claim on name that does not hold it
// and whose token is among tokens: see routing.Repository for why it is
// asked this way.
func (r *RoutingRepository) ClaimantWithRecord(ctx context.Context, name string, tokens []string) (routing.Domain, error) {
	if len(tokens) == 0 {
		return routing.Domain{}, routing.ErrNotFound
	}
	d, err := scanDomain(r.pool.QueryRow(ctx, claimantWithRecordSQL, name, tokens))
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		return routing.Domain{}, routing.ErrNotFound
	case err != nil:
		return routing.Domain{}, fmt.Errorf("finding the claim whose record is published: %w", err)
	}
	return d, nil
}

// The check that the claim does not hold its domain is the UPDATE's own
// WHERE. A concurrent SupersedeDomain that is making this claim the holder
// has the row locked; this statement waits for it, looks at the row again,
// and matches nothing.
const markClaimSQL = `
WITH marked AS (
    UPDATE domains
    SET verification_status = $2::domain_verification_status,
        verified_at = NULL,
        updated_at  = CASE WHEN verification_status = $2::domain_verification_status THEN updated_at ELSE now() END
    WHERE id = $1 AND verification_status <> 'verified'
    RETURNING id
)
SELECT EXISTS (SELECT 1 FROM marked), EXISTS (SELECT 1 FROM domains WHERE id = $1)`

// MarkClaim sets the status of a claim that does not hold its domain: see
// routing.Repository.
func (r *RoutingRepository) MarkClaim(ctx context.Context, id, status string) error {
	if status == routing.StatusVerified {
		// SetDomainStatus and SupersedeDomain are the two ways to hold a
		// domain, and both check what this would not.
		return fmt.Errorf("marking a claim: %q is not a status for a claim that holds nothing", status)
	}
	var marked, exists bool
	err := r.pool.QueryRow(ctx, markClaimSQL, id, status).Scan(&marked, &exists)
	switch {
	case isUnreadableID(err):
		return routing.ErrNotFound
	case err != nil:
		return fmt.Errorf("marking a claim: %w", err)
	case marked:
		return nil
	case exists:
		return routing.ErrHoldsDomain
	}
	return routing.ErrNotFound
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
