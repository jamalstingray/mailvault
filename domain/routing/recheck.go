package routing

import (
	"context"
	"log/slog"
	"time"
)

// recheckBatch bounds how many claims one RecheckDomains run looks at, and
// so how many DNS questions it asks. Whatever is left is due on the next.
const recheckBatch = 100

// claimantBatch bounds how many waiting claims on one name are read when its
// contest is settled. Each costs a string comparison, not a lookup: every
// claim's record is published at the same name.
const claimantBatch = 100

// recheckLookupTimeout bounds one DNS question asked by RecheckDomains.
const recheckLookupTimeout = 10 * time.Second

// RecheckDomains looks again at the record of each verified claim that is
// due: one nothing has looked at for the recheck interval, or one whose
// contest has run its window.
//
// For a claim that is not contested it only records the answer. A missing
// record is noted for the holder to see, and takes nothing away.
//
// For a contest whose window has ended it settles it, so that the mail held
// while it was open is not held for want of a request: the holder keeps the
// domain if its record is back; otherwise the oldest waiting claim whose
// record is published becomes the holder; and if there is none, the contest
// closes and the holder keeps the domain.
//
// A claim whose lookup fails is left as it was and comes up again on the
// next run. The error returned is the repository's: one that stops the run.
func (uc *UseCase) RecheckDomains(ctx context.Context) error {
	now := uc.now()
	due, err := uc.repo.DomainsToRecheck(ctx, now.Add(-uc.recheckInterval), now, recheckBatch)
	if err != nil {
		return err
	}
	for _, holder := range due {
		if err := uc.recheck(ctx, holder, now); err != nil {
			return err
		}
	}
	return nil
}

func (uc *UseCase) recheck(ctx context.Context, holder Domain, now time.Time) error {
	lookupCtx, cancel := context.WithTimeout(ctx, recheckLookupTimeout)
	recs, err := uc.lookupRecords(lookupCtx, holder.Name, holder.ID)
	cancel()
	if err != nil {
		// No answer: nothing to record, and nothing to decide on.
		return nil //nolint:nilerr // lookupRecords logged it; the claim comes up again next run
	}

	present := published(recs, holder.VerificationToken)
	if err := uc.repo.RecordTXTCheck(ctx, holder.ID, present, now); err != nil {
		return err
	}
	if present || holder.ContestedUntil == nil || now.Before(*holder.ContestedUntil) {
		return nil
	}

	claimants, err := uc.repo.DomainClaimants(ctx, holder.Name, claimantBatch)
	if err != nil {
		return err
	}
	for _, c := range claimants {
		if !published(recs, c.VerificationToken) {
			continue
		}
		if err := uc.repo.SupersedeDomain(ctx, holder.ID, c.ID, now); err != nil {
			return err
		}
		uc.log.WarnContext(ctx, "domain changed hands: the contest ended with the holder's record still gone",
			"domain_id", c.ID, "superseded_domain_id", holder.ID)
		return nil
	}

	uc.log.InfoContext(ctx, "domain contest closed: no claim's record is published, the holder keeps the domain",
		"domain_id", holder.ID)
	return uc.repo.CloseContest(ctx, holder.ID)
}

// RunRecheck calls RecheckDomains at once and then every every, until ctx is
// done. A failed run is logged and the next one tries again.
func (uc *UseCase) RunRecheck(ctx context.Context, every time.Duration) {
	ticker := time.NewTicker(every)
	defer ticker.Stop()
	for {
		// An error caused by ctx ending is the shutdown, not a failure.
		if err := uc.RecheckDomains(ctx); err != nil && ctx.Err() == nil {
			uc.log.ErrorContext(ctx, "domain recheck failed", slog.Any("error", err))
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}
