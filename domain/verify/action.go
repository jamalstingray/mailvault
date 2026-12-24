package verify

// Decide turns the four checks' results into one Action and the numeric
// score that gets stored in auth_results alongside it.
//
// This is the one place in domain/verify where the plan gives a literal
// specification instead of properties (plan-context.md) — the ladder below
// and the score table in computeScore are that specification, not an
// implementation detail open to reinterpretation.
//
// The legacy determineAction/riskScoreToAction are deliberately not ported.
// Their weights gave a content scorer up to 0.4 of the risk and a
// reputation score 0.3; with content cut and reputation reduced
// to DNSBL, those weights mean nothing here. Worse, legacy averaged DMARC
// into the score as one more signal. DMARC is not a signal — it is a policy
// the domain owner published about their own mail — so this ladder checks
// it first, as policy, and only asks the score a question for the mail a
// domain owner made no enforceable claim about (DMARC none, or p=none).
//
// Decide is pure: no DNS, no I/O, no clock. That is what makes it
// exhaustively table-testable (see action_test.go).
func Decide(cfg Config, r Result) (Action, float64) {
	// The score is computed unconditionally, even when a rule above 13
	// decides the action outright, so operators can tune QuarantineAt and
	// RejectAt against real traffic and clients can filter on it. Do not
	// move this below the switch "to save work" on the ladder's early
	// exits — that would silently stop storing the score for every
	// message rules 1-12 decide, which is most enforced mail.
	score := computeScore(r)

	switch {
	case cfg.DNSBLRejectAt > 0 && len(r.DNSBL.Listings) >= cfg.DNSBLRejectAt:
		// Rule 1: enough independent blocklist hits outweighs everything
		// else, including a DMARC pass below it in the ladder — see rule
		// 2's comment for why a pass does not save a blocklisted sender.
		//
		// The cfg.DNSBLRejectAt > 0 guard is load-bearing, not defensive
		// boilerplate: len(nil) >= 0 is true, so without it a zero value —
		// whether an operator's honest attempt to spell "disabled" as 0,
		// or simply an unset environment variable once Task 10 sources
		// this from the environment — would make this case match every
		// single message, including a clean DMARC pass with no listings
		// at all, before rule 2 or rule 3 ever run.
		return ActionReject, score

	case r.DMARC.Status == StatusPass && len(r.DNSBL.Listings) >= 1:
		// Rule 2: a DMARC pass authenticates *who* sent the message, not
		// *whether they are trustworthy*. An authenticated sender that is
		// also blocklisted is exactly the compromised-account case, so it
		// is tagged rather than waved through. Do not delete this as
		// "redundant with rule 4" — rule 4's bare DMARC-pass condition
		// would accept this exact case if this rule did not intercept it
		// first; that is the mistake this rule exists to prevent.
		return ActionQuarantine, score

	case r.DMARC.Status == StatusPass && (r.Rspamd.Status == StatusFail || r.Rspamd.Status == StatusSoftFail):
		// Rule 3 (Finding I1, Phase 2b review): the same principle as rule
		// 2, applied to rspamd instead of DNSBL — a DMARC pass
		// authenticates who sent the message, not whether they are
		// trustworthy. Before this rule existed, rule 2's own comment
		// already stated that principle but applied it only to DNSBL;
		// rspamd's verdict on a DMARC-passing message fell straight
		// through to rule 4's bare accept, regardless of how confident
		// rspamd was, making rspamd inert against exactly the spam class
		// it is the one check in this pipeline equipped to catch: a
		// spammer-registered domain publishing its own SPF/DKIM/DMARC
		// that align perfectly. Rule 10's "a third party's opinion does
		// not get to outrank what the domain owner published" defence
		// does not apply here — a p=none, no-record, or bare-pass domain
		// has published no enforcement request, so there is nothing being
		// outranked by consulting rspamd. Quarantine, not reject: an authenticated
		// sender still gets the benefit of the doubt (spec §6.4 — a
		// quarantined message is stored and readable, not dropped). Do
		// not delete this as "redundant with rule 4" for the same reason
		// rule 2 isn't: rule 4's bare DMARC-pass condition would accept
		// this exact case if this rule did not intercept it first.
		return ActionQuarantine, score

	case r.DMARC.Status == StatusPass:
		// Rule 4: an aligned, authenticated pass with no blocklist hit and
		// no adverse rspamd verdict. This is not just "the fallthrough for
		// a clean pass" — it is the one rule that lets a DMARC pass
		// override an adverse score. Plain forwarded/relayed mail (aligned
		// DKIM, broken SPF) scores 0.5, which is >= QuarantineAt on its
		// own; without this rule such mail would fall through to rule 14
		// and be quarantined despite having authenticated. See
		// TestDecide_Ladder/rule4_dmarc_pass_overrides_adverse_spf_score,
		// which fails if this case is removed.
		return ActionAccept, score

	case r.DMARC.Status == StatusFail && r.DMARC.Policy == policyReject && r.DMARC.Percent >= 100 && cfg.RejectOnPolicy:
		// Rule 5: the domain owner published p=reject and this deployment
		// has opted in to honouring it. Policy outranks the score
		// entirely — the score computed above is stored, but it is never
		// consulted to decide the action here, however clean the rest of
		// the message looks.
		//
		// The Percent >= 100 guard is a deliberate deviation from RFC 7489
		// §6.6.4, not an oversight: pct governs a domain's *gradual*
		// rollout of enforcement, and honouring it properly means applying
		// the policy to only that fraction of messages by random sampling
		// — which Decide's purity forbids (no randomness, no state). Given
		// that choice, this always resolves pct in the conservative
		// direction: a still-ramping p=reject (pct < 100) never produces a
		// hard reject here, it falls through to rule 6's quarantine
		// instead. The cost is under-enforcing a nearly-complete rollout;
		// the alternative — bouncing mail from a domain that explicitly
		// asked us not to enforce on 100% of its traffic yet — is worse.
		return ActionReject, score

	case r.DMARC.Status == StatusFail && r.DMARC.Policy == policyReject:
		// Rule 6: same published policy, but either this deployment has
		// not opted in to bouncing on it (DefaultConfig's conservative
		// default, RejectOnPolicy: false), or rule 5's Percent >= 100
		// guard didn't clear (a partially-rolled-out p=reject) — either
		// way, quarantine instead of reject.
		return ActionQuarantine, score

	case r.DMARC.Status == StatusFail && r.DMARC.Policy == policyQuarantine:
		// Rule 7: the domain owner's own published policy asked for this.
		return ActionQuarantine, score

	case r.DMARC.Status == StatusTempError:
		// Rule 8: DMARC could not be evaluated, for either of two reasons
		// CheckDMARC (dmarc.go) can produce — do not read this as "the
		// policy lookup failed" only:
		//   1. the DMARC record lookup itself hit a resolver outage
		//      (dmarc.go's lookupDMARCRecord path), or
		//   2. a record *was* found, neither identifier aligned, but SPF
		//      or DKIM could not itself be evaluated (Task 6's
		//      temperror-propagation: dmarc.go promotes an unevaluated
		//      leg into DMARCResult.Status == StatusTempError rather than
		//      reporting a confident StatusFail that might be wrong).
		// Either way this is not a malformed-From-header case — that is
		// StatusPermError, which deliberately falls through to the score
		// instead (see computeScore). Defer rather than bounce mail from a
		// domain that might publish p=reject.
		return ActionTempFail, score

	case r.SPF.Status == StatusTempError:
		// Rule 9: SPF could not be evaluated. Defer rather than guess at a
		// verdict from an incomplete picture.
		//
		// This is deliberately SPF only. r.DKIM.Status == StatusTempError
		// is NOT checked here, and that is not a gap to "complete":
		// whenever DKIM temp-errors, CheckDMARC folds that into
		// DMARCResult.Status == StatusTempError (as long as neither
		// identifier aligned), so it surfaces at rule 8, before this case
		// is even reached. Adding a DKIM disjunct here would be redundant
		// on the path that already worked, and actively wrong on domains
		// with EnableDMARC off or no DMARC record at all (DMARC.Status ==
		// StatusNone skips rule 8 entirely) — it would defer every such
		// message whenever one signature's key lookup blips, which this
		// rule is not meant to do. See
		// TestDecide_DKIMTempErrorReachesRule8ThroughDMARCPropagation.
		//
		// r.DNSBL.Status == StatusTempError is ALSO deliberately NOT
		// checked here (Finding I4, Phase 2b review — this rule used to
		// include it, and that was the defect it introduced). DNSBL
		// contributes to computeScore, not to any policy decision, and it
		// contributes at most 0.4 of a possible 1.0 — the same missing
		// return-code handling behind Finding C1 that turned an ordinary
		// blocklist rate-limit reply into an unconditional hard reject for
		// every message could, through this rule, just as easily have
		// turned it into an unconditional defer instead; disproportionate
		// either way. SPF is not the same kind of signal: RFC 7208 §2.6.1
		// itself endorses a 4xx when SPF evaluation cannot complete, and
		// an unresolved SPF leg is also a DMARC alignment input that rule
		// 8 above cannot always catch — a domain publishing no DMARC
		// record at all skips rule 8 entirely, so a DNS blip on SPF still
		// needs a catch of its own here. A reputation signal being
		// temporarily unavailable should leave that signal absent from
		// the score, not block delivery — see
		// TestDecide_DNSBLTempErrorDoesNotDeferDelivery.
		return ActionTempFail, score

	case r.Rspamd.Status == StatusFail && cfg.RejectOnPolicy:
		// Rule 10 (Task 11, gated per Finding I2 of the Phase 2b review):
		// rspamd's own high-confidence spam verdict, rejected outright
		// only once this deployment has opted in to rejecting on policy —
		// the same gate rules 5/6 apply to a domain's own published
		// p=reject. Before this fix, rspamd's reject bypassed
		// RejectOnPolicy entirely, which inverted the intended posture: a
		// third party's content opinion bounced mail unconditionally the
		// moment VERIFY_RSPAMD_URL was set, while the sending domain's own
		// explicitly published p=reject — much stronger evidence — only
		// quarantined until an operator opted in. Gating this the same way
		// means an rspamd false positive on an untuned instance is
		// recoverable (quarantined, not bounced) on a fresh deployment's
		// conservative default, exactly like every other reject path in
		// this ladder.
		//
		// This sits deliberately between rule 9 above and rule 13 below,
		// not above rules 1-9 and not folded into computeScore: rspamd is
		// advisory, not authoritative. Everything above this case is
		// either the sending domain's own published policy (DMARC, rules
		// 2-7) or a signal about the transport itself (DNSBL, rule 1; an
		// unfinished check, rules 8-9) — a third party's opinion about
		// message content does not get to outrank what the domain owner
		// published about their own mail, or override a policy this
		// deployment already decided to enforce. A message that reaches
		// this case has already cleared every one of those — DMARC none,
		// or a policy this Config doesn't enforce — so rspamd is the
		// first and only content-aware signal being consulted, on mail
		// nothing else had an opinion about. It still runs before rule
		// 13's score-based reject, not after: an operator who pays for
		// rspamd specifically to catch what SPF/DKIM/DMARC/DNSBL cannot
		// (spec §6.3's whole reason for rspamd existing) must not have
		// that verdict quietly outvoted by a marginal local score sitting
		// just under RejectAt.
		return ActionReject, score

	case r.Rspamd.Status == StatusFail:
		// Rule 11: same high-confidence verdict as rule 10, but
		// RejectOnPolicy is false (DefaultConfig's conservative default)
		// — quarantine instead of reject, mirroring rules 5/6's fallback
		// for an unenforced DMARC p=reject.
		return ActionQuarantine, score

	case r.Rspamd.Status == StatusSoftFail:
		// Rule 12: rspamd found the message suspicious but not certain —
		// "add header", "rewrite subject", "soft reject" or "greylist"
		// (see rspamd.go's rspamdStatus for why greylist lands here
		// specifically: this pipeline has no triplet store or
		// deferred-retry path to actually greylist with, spec §6.5). Tag
		// it rather than bounce it — the same asymmetry rule 7's DMARC
		// p=quarantine gets, for the same reason: "suspicious" is not
		// "confirmed", and there is no quarantine folder to lose the
		// message in (plan-context.md) if this call turns out wrong. This
		// case is never gated by RejectOnPolicy: it can only quarantine,
		// never reject, so there is nothing for that gate to guard.
		return ActionQuarantine, score

	case score >= cfg.RejectAt && cfg.RejectOnPolicy:
		// Rule 13: only reached for mail whose domain published no
		// enforceable DMARC policy (status none or the permerror case
		// below), and that rspamd — if configured at all — had no strong
		// opinion about. This is the majority of real mail, which is
		// exactly why the score gets a vote at all, gated the same way
		// rule 5 is.
		return ActionReject, score

	case score >= cfg.QuarantineAt:
		// Rule 14.
		return ActionQuarantine, score

	default:
		// Rule 15: e.g. an unsigned message from a domain with no SPF
		// record (score 0.1 + 0.2 = 0.3) — legitimate small-sender mail
		// that would be a worse failure to reject than the spam this
		// pipeline stops.
		return ActionAccept, score
	}
}

// computeScore is the table from task-8-brief.md, plus the DMARC permerror
// row this task's brief adds on top of it. It never returns a value outside
// [0, 1].
//
// Every contribution in the table is a multiple of 0.1, so the running
// total is accumulated as an integer count of tenths and converted to a
// float64 with a single division at the end, rather than by summing float64
// literals directly. float64(0.1) + float64(0.2) != float64(0.3) — each
// literal's own binary rounding error compounds differently through
// addition than through a single correctly-rounded division — so summing
// in float64 would make exact-value table tests like "0.1 + 0.2 = 0.3"
// fail on a value that is, in decimal, exactly correct.
//
// Every StatusNone (and, for SPF, StatusNeutral) row here assumes the
// underlying check actually ran and genuinely found nothing to report. A
// disabled check (EnableSPF/EnableDKIM false) also reports StatusNone —
// CheckSPF and CheckDKIM do not distinguish "ran, found nothing" from "did
// not run" the way CheckDNSBL does (dnsbl.go reserves StatusPass for the
// former and a dedicated disabled path for the latter) — so turning a check
// off biases every message's score upward as if it had been evaluated and
// come back clean-but-unsigned. EnableDMARC=true with both SPF and DKIM off
// is worse than an upward bias: no identifier can ever align, so every
// message from a domain that publishes DMARC lands on StatusFail and is
// quarantined or rejected wholesale by rules 5/6, regardless of the score.
// Preventing that combination is a Config.Validate concern (deferred to
// Task 10, where these settings are first sourced from the environment),
// not something computeScore can fix by itself — it can only score
// correctly the Result it's given.
func computeScore(r Result) float64 {
	var tenths int

	switch r.SPF.Status {
	case StatusFail:
		tenths += 5
	case StatusSoftFail:
		tenths += 2
	case StatusNone, StatusNeutral:
		// RFC 7208 §8.5: "neutral" MUST be treated exactly like "none" —
		// ?all is the cheapest way for a domain to publish a record while
		// asserting nothing, and it must not score better than publishing
		// no record at all.
		tenths += 1
	case StatusPermError:
		tenths += 1
	}
	// StatusPass has no case above, and neither does the switch's implicit
	// default: an SPF pass contributes nothing, deliberately — it is not
	// risk. Pinned directly by
	// TestDecide_ScoreContributions/spf_pass_scores_nothing so this stays
	// a decision, not something a "complete every case" pass quietly
	// changes.

	switch r.DKIM.Status {
	case StatusFail:
		tenths += 3
	case StatusNone:
		tenths += 2
		// StatusTempError deliberately contributes nothing, and is
		// deliberately absent from this switch rather than added as a
		// zero-weighted case: a signature that was present but could not
		// be verified because of a DNS blip fetching the public key is
		// weak evidence of legitimacy — a forger has no reason to sign a
		// message at all — so it must not be penalised as heavily as a
		// confirmed absence (StatusNone) or a confirmed forgery
		// (StatusFail). This is a decision, not an oversight: do not
		// "complete" this switch by scoring temperror like a fail.
	}

	// Each independent blocklist listing is additive: two listings are
	// twice the evidence one is, right up until rule 1 in Decide rejects
	// outright without consulting the score at all.
	tenths += 4 * len(r.DNSBL.Listings)

	if r.DMARC.Status == StatusPermError {
		// A malformed From header (missing, unparsable, or duplicated —
		// the DMARC-split vector closed in Task 6) means the message
		// could not be evaluated for alignment at all. That is not the
		// same as a domain that simply publishes no DMARC record
		// (StatusNone, which contributes nothing here) — it is malformed
		// in a way that defeats authentication, so it is scored. The
		// arithmetic this sets: a plain unsigned message from a domain
		// with no SPF record already scores 0.1 (SPF none) + 0.2 (DKIM
		// none) = 0.3 and is accepted; adding this +0.3 takes the same
		// message to 0.6, over QuarantineAt (0.5), so it is tagged
		// instead of silently accepted or bounced outright.
		tenths += 3
	}

	// Every contribution above is >= 0, so tenths can never actually go
	// negative today; the floor clamp is kept anyway so the [0, 1] range
	// promised by this function's doc comment holds by construction, not
	// by "nothing currently subtracts" — a future contribution that does
	// subtract must not have to remember to add this back.
	if tenths < 0 {
		tenths = 0
	}
	if tenths > 10 {
		tenths = 10
	}
	return float64(tenths) / 10
}
