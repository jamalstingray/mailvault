package routing

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"
)

// recheckBatch bounds how many claims one RecheckDomains run looks at, and
// so how many DNS questions it asks: half of it for contests that have
// ended, half for ordinary rechecks. Whatever is left is due on the next.
const recheckBatch = 100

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
// next run. So is one the repository fails on: a run goes through the
// domains of many accounts, and what goes wrong with one of them must not
// decide whether the others are looked at. Those failures are counted and
// returned as one error when the run is over.
func (uc *UseCase) RecheckDomains(ctx context.Context) error {
	now := uc.now()
	due, err := uc.repo.DomainsToRecheck(ctx, now.Add(-uc.recheckInterval), now, recheckBatch)
	if err != nil {
		return err
	}

	var (
		failed  int
		first   error
		firstID string
	)
	for _, holder := range due {
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := uc.recheck(ctx, holder); err != nil {
			if failed == 0 {
				first, firstID = err, holder.ID
			}
			failed++
		}
	}
	if failed > 0 {
		return fmt.Errorf("rechecking %d of %d domains failed, the first of them %s: %w", failed, len(due), firstID, first)
	}
	return nil
}

// recheck looks at one claim and acts on the answer.
//
// holder is what the run read before it asked DNS anything, and the answer
// can be a long time coming: a request may have looked at the same claim,
// ended its contest or opened another in between. So every write here names
// what it is based on (when the question was asked, which contest is being
// ended) and the repository refuses it if that is no longer how things
// stand. A refusal is not a failure. It means somebody with a later answer
// has already decided, and this one has nothing to add.
func (uc *UseCase) recheck(ctx context.Context, holder Domain) error {
	asked := uc.now()
	lookupCtx, cancel := context.WithTimeout(ctx, recheckLookupTimeout)
	recs, err := uc.lookupRecords(lookupCtx, holder.Name, holder.ID)
	cancel()
	if err != nil {
		// No answer: nothing to record, and nothing to decide on.
		return nil //nolint:nilerr // lookupRecords logged it; the claim comes up again next run
	}

	present := published(recs, holder.VerificationToken)
	err = uc.repo.RecordTXTCheck(ctx, holder.ID, present, asked)
	switch {
	case errors.Is(err, ErrOutdated):
		return nil
	case err != nil:
		return err
	}
	if present || holder.ContestedUntil == nil || asked.Before(*holder.ContestedUntil) {
		return nil
	}

	claimant, err := uc.repo.ClaimantWithRecord(ctx, holder.Name, publishedTokens(recs))
	switch {
	case errors.Is(err, ErrNotFound):
		err := uc.repo.CloseContest(ctx, holder.ID, *holder.ContestedUntil)
		switch {
		case errors.Is(err, ErrOutdated):
			return nil
		case err != nil:
			return err
		}
		uc.log.InfoContext(ctx, "domain contest closed: no claim's record is published, the holder keeps the domain",
			"domain_id", holder.ID)
		return nil
	case err != nil:
		return err
	}

	err = uc.repo.SupersedeDomain(ctx, holder.ID, claimant.ID, asked)
	switch {
	case errors.Is(err, ErrDomainTaken):
		// A request settled it first, or the holder's record came back.
		return nil
	case err != nil:
		return err
	}
	uc.log.WarnContext(ctx, "domain changed hands: the contest ended with the holder's record still gone",
		"domain_id", claimant.ID, "superseded_domain_id", holder.ID)
	return nil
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
