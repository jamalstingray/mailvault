package routing

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"time"
)

// TXTName is the DNS name a domain's verification TXT record must be
// published under.
func TXTName(domain string) string { return "_mailvault." + domain }

// TXTValue is the exact TXT record value VerifyDomain looks for.
func TXTValue(token string) string { return "mailvault-verify=" + token }

// lookupRecords returns the values published at name's verification record.
// A name with no such record is an empty answer, not an error. Any other
// failure (a resolver outage, a timeout) is ErrDNSUnavailable, which every
// caller treats as no answer at all: a flaky resolver must never look like a
// record that was taken down.
func (uc *UseCase) lookupRecords(ctx context.Context, name, domainID string) ([]string, error) {
	recs, err := uc.dns.LookupTXT(ctx, TXTName(name))
	if err != nil {
		var dnsErr *net.DNSError
		if errors.As(err, &dnsErr) && dnsErr.IsNotFound {
			return nil, nil
		}
		// Deliberately omits the error itself: *net.DNSError carries the
		// looked-up name, which encodes the domain being verified.
		uc.log.WarnContext(ctx, "domain verification: dns lookup unavailable", "domain_id", domainID)
		return nil, fmt.Errorf("%w: dns lookup failed", ErrDNSUnavailable)
	}
	return recs, nil
}

// published reports whether token's record is among recs.
func published(recs []string, token string) bool {
	want := TXTValue(token)
	for _, r := range recs {
		if strings.TrimSpace(r) == want {
			return true
		}
	}
	return false
}

// publishedTokens returns the verification tokens among recs, whoever's
// they are.
//
// recs is what the owner of a DNS zone chose to publish, and what comes out
// of here is handed to the repository to look claims up by. So only a value
// with the exact shape of a token this server issues gets through. Anything
// else could not be a claim's token, and need not even be text: a TXT string
// is bytes, and a database asked to compare a column with bytes that are
// not valid text answers with an error, not with "no match".
func publishedTokens(recs []string) []string {
	var tokens []string
	for _, r := range recs {
		if token, ok := strings.CutPrefix(strings.TrimSpace(r), TXTValue("")); ok && isToken(token) {
			tokens = append(tokens, token)
		}
	}
	return tokens
}

// isToken reports whether s has the shape newVerificationToken gives one:
// tokenBytes bytes in lower-case hex.
func isToken(s string) bool {
	if len(s) != 2*tokenBytes {
		return false
	}
	for i := range len(s) {
		if c := s[i]; (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

// VerifyDomain looks up the domain's verification TXT record and acts on
// what it finds. A DNS failure that is not "no such record" changes nothing
// and returns ErrDNSUnavailable.
//
// For a claim that does not hold the domain:
//
//   - its record is not published: StatusFailed, ErrVerificationFailed (a
//     StatusSuperseded claim keeps that status: see markRefused);
//   - published, and nobody holds the domain: StatusVerified;
//   - published, and so is the holder's: StatusFailed, ErrDomainTaken. DNS
//     vouches for both, and the holder keeps what it has;
//   - published, and the holder's is gone: a contest. The claim waits as
//     StatusPending and the answer is a *ContestedError naming when the
//     contest can be settled. Verifying again from then on, with the
//     holder's record still gone, settles it: see settle for who the
//     domain goes to. It is this claim unless an older one has its record
//     published as well, in which case this one is refused as above.
//
// For the claim that holds the domain, the call only records whether its
// record is still there. A missing record takes nothing away: people remove
// it once the domain works, and losing the domain for that would stop their
// mail without anyone else having asked for it. Finding the record ends a
// contest.
//
// Other requests and the recheck job act on the same claims. If one of them
// settles a contest in this claim's favour while this call is under way, the
// answer is the domain, verified: every write here that could say otherwise
// is one the repository refuses for a claim that holds its domain.
func (uc *UseCase) VerifyDomain(ctx context.Context, userID, id string) (Domain, error) {
	d, err := uc.verifyDomain(ctx, userID, id)
	if errors.Is(err, ErrOutdated) {
		// The holder was looked at between this request's question to DNS
		// and its write, and this answer is the older of the two. Ask once
		// more, so the caller is answered from what DNS says now.
		d, err = uc.verifyDomain(ctx, userID, id)
	}
	switch {
	case errors.Is(err, ErrHoldsDomain):
		return uc.repo.GetDomain(ctx, userID, id)
	case errors.Is(err, ErrOutdated):
		// Overtaken twice running. Nothing was decided or written, which
		// is what this error already means to a caller: ask again.
		return Domain{}, fmt.Errorf("%w: the domain was being looked at by another request", ErrDNSUnavailable)
	}
	return d, err
}

func (uc *UseCase) verifyDomain(ctx context.Context, userID, id string) (Domain, error) {
	d, err := uc.repo.GetDomain(ctx, userID, id)
	if err != nil {
		return Domain{}, err
	}

	// When the question was asked, not when it was answered: that is the
	// time the answer is good for, and what the repository orders two
	// answers about one claim by.
	now := uc.now()
	recs, err := uc.lookupRecords(ctx, d.Name, id)
	if err != nil {
		return Domain{}, err
	}
	mine := published(recs, d.VerificationToken)

	if d.Status == StatusVerified {
		// ErrOutdated: a later look has been recorded, and it stands.
		if err := uc.repo.RecordTXTCheck(ctx, id, mine, now); err != nil && !errors.Is(err, ErrOutdated) {
			return Domain{}, err
		}
		if !mine {
			uc.log.InfoContext(ctx, "verified domain: record not found, claim kept", "domain_id", id)
		}
		return uc.repo.GetDomain(ctx, userID, id)
	}

	if !mine {
		if err := uc.markRefused(ctx, d); err != nil {
			return Domain{}, err
		}
		uc.log.InfoContext(ctx, "domain verification failed", "domain_id", id)
		return Domain{}, ErrVerificationFailed
	}

	holder, err := uc.repo.VerifiedDomain(ctx, d.Name)
	switch {
	case errors.Is(err, ErrNotFound):
		return uc.takeFreeDomain(ctx, d, now)
	case err != nil:
		return Domain{}, err
	}

	if published(recs, holder.VerificationToken) {
		// Seeing the holder's record is an answer about it like any other,
		// and it ends a contest whoever asked.
		if err := uc.repo.RecordTXTCheck(ctx, holder.ID, true, now); err != nil && !errors.Is(err, ErrOutdated) {
			return Domain{}, err
		}
		return Domain{}, uc.refuseTaken(ctx, d)
	}

	if holder.ContestedUntil == nil || now.Before(*holder.ContestedUntil) {
		until, err := uc.repo.OpenContest(ctx, holder.ID, now.Add(uc.contestWindow), now)
		if errors.Is(err, ErrNotFound) {
			// The holder stopped holding the domain since it was read.
			return Domain{}, uc.refuseTaken(ctx, d)
		}
		if err != nil {
			return Domain{}, err
		}
		// Waiting, not refused: the record matched.
		if err := uc.repo.MarkClaim(ctx, id, StatusPending); err != nil {
			return Domain{}, err
		}
		if holder.ContestedUntil == nil {
			uc.log.WarnContext(ctx, "domain contested: a second account proved its record and the holder's is gone",
				"domain_id", holder.ID, "claimant_domain_id", id, "until", until)
		}
		return Domain{}, &ContestedError{Until: until}
	}

	// The window has run out. Whose the domain is now is decided by the
	// one rule the recheck job also goes by, and it need not be this claim:
	// an older one whose record is published too comes first.
	winner, err := uc.settle(ctx, holder, recs, now)
	if err != nil {
		return Domain{}, err
	}
	if winner != id {
		// Another claim took it, or it was settled while this request was
		// under way. refuseTaken finds out which: if what was settled made
		// this claim the holder, VerifyDomain answers with the domain.
		return Domain{}, uc.refuseTaken(ctx, d)
	}
	return uc.repo.GetDomain(ctx, userID, id)
}

// settle ends a contest whose window has run out, on an answer asked for at
// asked that did not hold the holder's record: recs. It is the one place
// that decides who a contested domain goes to. A request to verify and the
// recheck job both come here, so the two cannot come to differ.
//
// The window is the holder's time to answer and nothing else. It is not a
// wait each claim has to serve, and whoever opened the contest has no
// standing for having opened it. Once the window has passed with the
// holder's record still gone, the domain goes to the claim DNS vouches for
// now: the oldest claim on the name whose record is in recs. That may be a
// claim made after the contest opened. Only someone who controls the
// domain's DNS can put a record there, and the holder has had the whole
// window to say the domain is still theirs.
//
// With no such claim the contest closes and the holder keeps the domain.
//
// settle returns the id of the claim it made the holder, or "" when it
// moved nothing: the contest closed, or what holder was read as is no
// longer how things stand, and somebody with a later answer has decided.
func (uc *UseCase) settle(ctx context.Context, holder Domain, recs []string, asked time.Time) (winner string, err error) {
	claimant, err := uc.repo.ClaimantWithRecord(ctx, holder.Name, publishedTokens(recs))
	switch {
	case errors.Is(err, ErrNotFound):
		err := uc.repo.CloseContest(ctx, holder.ID, *holder.ContestedUntil)
		switch {
		case errors.Is(err, ErrOutdated):
			return "", nil
		case err != nil:
			return "", err
		}
		uc.log.InfoContext(ctx, "domain contest closed: no claim's record is published, the holder keeps the domain",
			"domain_id", holder.ID)
		return "", nil
	case err != nil:
		return "", err
	}

	err = uc.repo.SupersedeDomain(ctx, holder.ID, claimant.ID, asked)
	switch {
	case errors.Is(err, ErrDomainTaken):
		// Settled first by someone else, or the holder's record came back.
		return "", nil
	case err != nil:
		return "", err
	}
	uc.log.WarnContext(ctx, "domain changed hands: the contest ended with the holder's record still gone",
		"domain_id", claimant.ID, "superseded_domain_id", holder.ID)
	return claimant.ID, nil
}

// takeFreeDomain verifies a claim on a domain nobody holds.
func (uc *UseCase) takeFreeDomain(ctx context.Context, d Domain, now time.Time) (Domain, error) {
	if err := uc.repo.SetDomainStatus(ctx, d.ID, StatusVerified, &now); err != nil {
		// Another account took the verified claim on this name between the
		// look and the write (idx_domains_one_verified).
		if errors.Is(err, ErrDomainTaken) {
			return Domain{}, uc.refuseTaken(ctx, d)
		}
		return Domain{}, err
	}
	if err := uc.repo.RecordTXTCheck(ctx, d.ID, true, now); err != nil && !errors.Is(err, ErrOutdated) {
		return Domain{}, err
	}
	uc.log.InfoContext(ctx, "domain verified", "domain_id", d.ID)
	return uc.repo.GetDomain(ctx, d.UserID, d.ID)
}

// refuseTaken records a claim that lost to the holder and returns
// ErrDomainTaken.
//
// The TXT record matched, so this is not a verification failure in the DNS
// sense. But the row must not be left pending either, or the caller would
// keep retrying a claim that cannot be granted while the other one stands.
// Recording it as failed says what is true: this claim routes no mail. A
// failure to write even that is returned as-is rather than masked, so a
// database fault never looks like a squatting conflict.
func (uc *UseCase) refuseTaken(ctx context.Context, d Domain) error {
	if err := uc.markRefused(ctx, d); err != nil {
		return err
	}
	uc.log.WarnContext(ctx, "domain verification refused: already verified by another account", "domain_id", d.ID)
	return ErrDomainTaken
}

// markRefused records that a claim was looked at and does not hold its
// domain. That is StatusFailed, except for a claim that is StatusSuperseded:
// it routes no mail either way, and "superseded" is what tells its account
// why. It stops being that when the claim contests the domain in its turn.
func (uc *UseCase) markRefused(ctx context.Context, d Domain) error {
	if d.Status == StatusSuperseded {
		// Nothing to write, but the question MarkClaim answers still has to
		// be asked: d is what was read, not what is.
		return uc.repo.MarkClaim(ctx, d.ID, StatusSuperseded)
	}
	return uc.repo.MarkClaim(ctx, d.ID, StatusFailed)
}
