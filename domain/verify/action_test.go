package verify

import (
	"context"
	"testing"
)

// ladderCase is one row of the ladder table (Decide's ladder in action.go).
// rule identifies which of the fifteen numbered rules this case is meant to
// exercise; TestDecide_LadderTableCoversEveryRule checks that every rule
// number 1-15 has at least one case. That check is
// bookkeeping over this label, not a guarantee that the case actually
// depends on the rule it claims — a case can carry a rule number and still
// pass unchanged if that rule is deleted (see the two rule 4 cases below:
// deleting that rule from Decide leaves the first green and fails only the
// second).
type ladderCase struct {
	name       string
	rule       int
	cfg        Config
	result     Result
	wantAction Action
	wantScore  float64
}

// ladderCases has at least one row per rule 1-15. Rules 3, 4 and 6 get two
// rows each, because each covers two materially different shapes: rspamd
// fail vs. softfail under a DMARC pass (3), the bare accept vs. the accept
// that overrides an adverse score (4), and p=reject downgraded by
// RejectOnPolicy=false vs. by a partial pct rollout (6).
var ladderCases = []ladderCase{
	{
		name: "rule1_two_dnsbl_listings_rejects_even_with_no_other_signal",
		rule: 1,
		cfg:  DefaultConfig(), // DNSBLRejectAt: 2
		result: Result{
			DMARC: DMARCResult{Status: StatusNone},
			DNSBL: DNSBLResult{Status: StatusFail, Listings: []string{"zen.spamhaus.org", "b.barracudacentral.org"}},
		},
		wantAction: ActionReject,
		wantScore:  0.8, // 2 listings * 0.4
	},
	{
		name: "rule2_dmarc_pass_with_one_dnsbl_listing_quarantines_not_accepts",
		rule: 2,
		cfg:  DefaultConfig(),
		result: Result{
			DMARC: DMARCResult{Status: StatusPass},
			DNSBL: DNSBLResult{Status: StatusFail, Listings: []string{"zen.spamhaus.org"}},
		},
		wantAction: ActionQuarantine,
		wantScore:  0.4,
	},
	{
		// rule 3: the same principle rule 2 applies to DNSBL -- a DMARC pass
		// authenticates who sent the message, not whether they are
		// trustworthy -- applied to rspamd instead. Score here is 0, well
		// under QuarantineAt, so this can only be rule 3 firing, not the
		// score-based rules below.
		name: "rule3_dmarc_pass_with_rspamd_reject_quarantines_not_accepts",
		rule: 3,
		cfg:  DefaultConfig(),
		result: Result{
			DMARC:  DMARCResult{Status: StatusPass},
			Rspamd: RspamdResult{Status: StatusFail, Action: "reject"},
		},
		wantAction: ActionQuarantine,
		wantScore:  0,
	},
	{
		// rule 3's other half: rspamd's advisory (not certain) verdict gets
		// the same treatment as its reject verdict when DMARC passed --
		// quarantine, not the bare accept rule 4 would otherwise give a
		// clean DMARC pass.
		name: "rule3_dmarc_pass_with_rspamd_softfail_quarantines_not_accepts",
		rule: 3,
		cfg:  DefaultConfig(),
		result: Result{
			DMARC:  DMARCResult{Status: StatusPass},
			Rspamd: RspamdResult{Status: StatusSoftFail, Action: "add header"},
		},
		wantAction: ActionQuarantine,
		wantScore:  0,
	},
	{
		name: "rule4_dmarc_pass_with_no_listings_accepts",
		rule: 4,
		cfg:  DefaultConfig(),
		result: Result{
			DMARC: DMARCResult{Status: StatusPass},
		},
		wantAction: ActionAccept,
		wantScore:  0,
	},
	{
		// The case above alone has score 0, so deleting rule 4 from the
		// switch leaves this test green -- it falls through to rule 15's
		// Accept by coincidence, not because rule 4 did anything. This
		// case's score (0.5) is >= QuarantineAt, so without rule 4
		// intercepting it, it falls through to rule 14 and quarantines
		// instead. That is the behaviour rule 4 exists for: a DMARC pass
		// (aligned DKIM, say, on ordinary forwarded mail with broken SPF)
		// must override an adverse score, not just coexist with a clean
		// one. Deleting rule 4 from Decide's switch fails this case and not
		// the case above -- the mechanical proof that this one has teeth
		// and the other, by itself, does not.
		name: "rule4_dmarc_pass_overrides_adverse_spf_score",
		rule: 4,
		cfg:  DefaultConfig(),
		result: Result{
			DMARC: DMARCResult{Status: StatusPass},
			SPF:   SPFResult{Status: StatusFail}, // +0.5 == cfg.QuarantineAt
		},
		wantAction: ActionAccept,
		wantScore:  0.5,
	},
	{
		name: "rule5_dmarc_fail_p_reject_with_rejectonpolicy_true_rejects",
		rule: 5,
		cfg: func() Config {
			c := DefaultConfig()
			c.RejectOnPolicy = true
			return c
		}(),
		result: Result{
			DMARC: DMARCResult{Status: StatusFail, Policy: policyReject, Percent: 100},
		},
		wantAction: ActionReject,
		wantScore:  0,
	},
	{
		name: "rule6_dmarc_fail_p_reject_with_rejectonpolicy_false_quarantines",
		rule: 6,
		cfg:  DefaultConfig(), // RejectOnPolicy: false
		result: Result{
			DMARC: DMARCResult{Status: StatusFail, Policy: policyReject, Percent: 100},
		},
		wantAction: ActionQuarantine,
		wantScore:  0,
	},
	{
		// A p=reject published at a partial rollout percentage must not
		// reject even with RejectOnPolicy true -- it falls through rule 5's
		// Percent >= 100 guard to rule 6's quarantine instead. See the rule
		// 5 case above for the pct=100 (fully rolled out) counterpart that
		// does reject.
		name: "rule6_dmarc_fail_p_reject_partial_rollout_quarantines_not_rejects",
		rule: 6,
		cfg: func() Config {
			c := DefaultConfig()
			c.RejectOnPolicy = true // even opted in, a partial pct never rejects
			return c
		}(),
		result: Result{
			DMARC: DMARCResult{Status: StatusFail, Policy: policyReject, Percent: 50},
		},
		wantAction: ActionQuarantine,
		wantScore:  0,
	},
	{
		name: "rule7_dmarc_fail_p_quarantine_quarantines",
		rule: 7,
		cfg:  DefaultConfig(),
		result: Result{
			DMARC: DMARCResult{Status: StatusFail, Policy: policyQuarantine},
		},
		wantAction: ActionQuarantine,
		wantScore:  0,
	},
	{
		name: "rule8_dmarc_temperror_defers",
		rule: 8,
		cfg:  DefaultConfig(),
		result: Result{
			DMARC: DMARCResult{Status: StatusTempError},
		},
		wantAction: ActionTempFail,
		wantScore:  0,
	},
	{
		name: "rule9_spf_temperror_defers",
		rule: 9,
		cfg:  DefaultConfig(),
		result: Result{
			DMARC: DMARCResult{Status: StatusNone},
			SPF:   SPFResult{Status: StatusTempError},
		},
		wantAction: ActionTempFail,
		wantScore:  0, // temperror is not a scored SPF status
	},
	{
		// rule 10: rspamd's reject verdict is gated by RejectOnPolicy, the
		// same as a domain's own published p=reject (rules 5/6). Score here
		// is 0, well under RejectAt, so this can only be rule 10 firing,
		// not the score-based rule 13.
		name: "rule10_rspamd_reject_verdict_with_rejectonpolicy_true_rejects",
		rule: 10,
		cfg: func() Config {
			c := DefaultConfig()
			c.RejectOnPolicy = true
			return c
		}(),
		result: Result{
			DMARC:  DMARCResult{Status: StatusNone},
			Rspamd: RspamdResult{Status: StatusFail, Action: "reject"},
		},
		wantAction: ActionReject,
		wantScore:  0,
	},
	{
		// rule 10's fallback, mirroring rule 6's relationship to rule 5:
		// RejectOnPolicy false (DefaultConfig's default) turns the same
		// rspamd reject verdict into a quarantine instead of a bounce.
		name: "rule11_rspamd_reject_verdict_with_rejectonpolicy_false_quarantines",
		rule: 11,
		cfg:  DefaultConfig(),
		result: Result{
			DMARC:  DMARCResult{Status: StatusNone},
			Rspamd: RspamdResult{Status: StatusFail, Action: "reject"},
		},
		wantAction: ActionQuarantine,
		wantScore:  0,
	},
	{
		// rule 12: a suspicious-but-not-certain rspamd verdict
		// (StatusSoftFail -- "add header", "rewrite subject", "soft reject"
		// or "greylist") always quarantines, never rejects, so it is never
		// gated by RejectOnPolicy -- and does so ahead of the local score
		// exactly the same way rule 10/11 does.
		name: "rule12_rspamd_softfail_verdict_quarantines",
		rule: 12,
		cfg:  DefaultConfig(),
		result: Result{
			DMARC:  DMARCResult{Status: StatusNone},
			Rspamd: RspamdResult{Status: StatusSoftFail, Action: "add header"},
		},
		wantAction: ActionQuarantine,
		wantScore:  0,
	},
	{
		name: "rule13_score_at_rejectat_with_rejectonpolicy_true_rejects",
		rule: 13,
		cfg: func() Config {
			c := DefaultConfig()
			c.RejectOnPolicy = true
			return c
		}(),
		result: Result{
			DMARC: DMARCResult{Status: StatusNone},
			SPF:   SPFResult{Status: StatusFail},                                           // +0.5
			DNSBL: DNSBLResult{Status: StatusFail, Listings: []string{"zen.spamhaus.org"}}, // +0.4
		},
		wantAction: ActionReject,
		wantScore:  0.9, // == cfg.RejectAt
	},
	{
		name: "rule14_score_at_quarantineat_below_rejectat_quarantines",
		rule: 14,
		cfg: func() Config {
			c := DefaultConfig()
			c.RejectOnPolicy = true // even with reject enabled, score alone isn't enough
			return c
		}(),
		result: Result{
			DMARC: DMARCResult{Status: StatusNone},
			SPF:   SPFResult{Status: StatusFail}, // +0.5 == cfg.QuarantineAt, < cfg.RejectAt
		},
		wantAction: ActionQuarantine,
		wantScore:  0.5,
	},
	{
		// A sender who authenticates their own domain and writes a second
		// From, naming a domain that publishes p=reject: DMARC evaluates
		// neither, and every other check passes. The score alone (0.3)
		// would accept it, with the second name shown to the reader.
		name: "rule14_a_from_that_cannot_be_evaluated_quarantines_whatever_the_score",
		rule: 14,
		cfg:  DefaultConfig(),
		result: Result{
			DMARC: DMARCResult{Status: StatusPermError}, // +0.3, under cfg.QuarantineAt
			SPF:   SPFResult{Status: StatusPass, Domain: "evil.example"},
			DKIM:  DKIMResult{Status: StatusPass},
		},
		wantAction: ActionQuarantine,
		wantScore:  0.3,
	},
	{
		name: "rule15_unsigned_mail_from_domain_with_no_spf_record_accepts",
		rule: 15,
		cfg:  DefaultConfig(),
		result: Result{
			DMARC: DMARCResult{Status: StatusNone},
			SPF:   SPFResult{Status: StatusNone},  // +0.1
			DKIM:  DKIMResult{Status: StatusNone}, // +0.2
		},
		wantAction: ActionAccept,
		wantScore:  0.3, // legitimate small-sender mail
	},
}

// TestDecide_Ladder pins the action and the score for every ladder rule
// in action.go, in the exact combination that is meant to reach it.
func TestDecide_Ladder(t *testing.T) {
	for _, tc := range ladderCases {
		t.Run(tc.name, func(t *testing.T) {
			gotAction, gotScore := Decide(tc.cfg, tc.result)
			if gotAction != tc.wantAction {
				t.Errorf("rule %d: Action = %q, want %q", tc.rule, gotAction, tc.wantAction)
			}
			if gotScore != tc.wantScore {
				t.Errorf("rule %d: Score = %v, want %v", tc.rule, gotScore, tc.wantScore)
			}
		})
	}
}

// TestDecide_LadderTableCoversEveryRule checks that ladderCases has at
// least one row labelled with each of the fifteen ladder rules.
//
// This is table-completeness bookkeeping over the hand-maintained `rule`
// field, not a test of Decide's behaviour, and it must not be described as
// one: it cannot detect whether a labelled case actually depends on the
// rule it claims to prove, only that the label exists. The
// rule4_dmarc_pass_with_no_listings_accepts case shows the gap: it is
// labelled rule 4 and this check passes, but deleting that rule from
// Decide's switch leaves that case's assertions still green, because its
// score is 0 and it falls through to the default Accept rule by
// coincidence. Genuine reachability evidence requires a case constructed so
// the rule's deletion changes the case's outcome (see
// rule4_dmarc_pass_overrides_adverse_spf_score above: deleting the rule
// fails that case, and only that case).
func TestDecide_LadderTableCoversEveryRule(t *testing.T) {
	seen := make(map[int]bool)
	for _, tc := range ladderCases {
		seen[tc.rule] = true
	}
	for rule := 1; rule <= 15; rule++ {
		if !seen[rule] {
			t.Errorf("ladder rule %d has no test case in ladderCases", rule)
		}
	}
}

// scoreCase is one row of the score table (computeScore), isolated from
// every other signal so its exact contribution can be pinned. DMARC.Status
// is left at StatusNone (or set explicitly for the DMARC row) so the ladder
// falls through to the score-based rules and doesn't mask the value under
// test.
type scoreCase struct {
	name       string
	result     Result
	wantScore  float64
	wantAction Action // computed against DefaultConfig()'s thresholds
}

var scoreCases = []scoreCase{
	{
		name:       "spf_fail",
		result:     Result{DMARC: DMARCResult{Status: StatusNone}, SPF: SPFResult{Status: StatusFail}},
		wantScore:  0.5,
		wantAction: ActionQuarantine, // 0.5 >= QuarantineAt
	},
	{
		name:       "spf_softfail",
		result:     Result{DMARC: DMARCResult{Status: StatusNone}, SPF: SPFResult{Status: StatusSoftFail}},
		wantScore:  0.2,
		wantAction: ActionAccept,
	},
	{
		name:       "spf_none",
		result:     Result{DMARC: DMARCResult{Status: StatusNone}, SPF: SPFResult{Status: StatusNone}},
		wantScore:  0.1,
		wantAction: ActionAccept,
	},
	{
		name:       "spf_permerror",
		result:     Result{DMARC: DMARCResult{Status: StatusNone}, SPF: SPFResult{Status: StatusPermError}},
		wantScore:  0.1,
		wantAction: ActionAccept,
	},
	{
		// RFC 7208 §8.5 requires "neutral" to be treated exactly like
		// "none" — a domain publishing ?all must not score better than one
		// publishing nothing at all. spf.go really does produce
		// StatusNeutral (blitiri.com.ar/go/spf's spf.Neutral, mapped in
		// spfStatus), so this is a live case, not hypothetical.
		name:       "spf_neutral_scores_the_same_as_none",
		result:     Result{DMARC: DMARCResult{Status: StatusNone}, SPF: SPFResult{Status: StatusNeutral}},
		wantScore:  0.1,
		wantAction: ActionAccept,
	},
	{
		// Pins the switch's implicit zero for a passing SPF check.
		name:       "spf_pass_scores_nothing",
		result:     Result{DMARC: DMARCResult{Status: StatusNone}, SPF: SPFResult{Status: StatusPass}},
		wantScore:  0,
		wantAction: ActionAccept,
	},
	{
		name:       "dkim_fail",
		result:     Result{DMARC: DMARCResult{Status: StatusNone}, DKIM: DKIMResult{Status: StatusFail}},
		wantScore:  0.3,
		wantAction: ActionAccept,
	},
	{
		name:       "dkim_none",
		result:     Result{DMARC: DMARCResult{Status: StatusNone}, DKIM: DKIMResult{Status: StatusNone}},
		wantScore:  0.2,
		wantAction: ActionAccept,
	},
	{
		name: "dnsbl_one_listing",
		result: Result{
			DMARC: DMARCResult{Status: StatusNone},
			DNSBL: DNSBLResult{Status: StatusFail, Listings: []string{"zen.spamhaus.org"}},
		},
		wantScore:  0.4,
		wantAction: ActionAccept,
	},
	{
		// The one row whose action is not what its score alone would give:
		// 0.3 is under QuarantineAt, and rule 14 tags a message with no
		// From that could be checked at any score.
		name:       "dmarc_permerror",
		result:     Result{DMARC: DMARCResult{Status: StatusPermError}},
		wantScore:  0.3,
		wantAction: ActionQuarantine,
	},
}

// TestDecide_ScoreContributions pins the individual score contributions in
// computeScore's table, each isolated from every other signal.
func TestDecide_ScoreContributions(t *testing.T) {
	cfg := DefaultConfig()
	for _, tc := range scoreCases {
		t.Run(tc.name, func(t *testing.T) {
			gotAction, gotScore := Decide(cfg, tc.result)
			if gotScore != tc.wantScore {
				t.Errorf("Score = %v, want %v", gotScore, tc.wantScore)
			}
			if gotAction != tc.wantAction {
				t.Errorf("Action = %q, want %q", gotAction, tc.wantAction)
			}
		})
	}
}

// TestDecide_DKIMTempErrorScoresNothing pins the deliberate zero
// contribution for DKIM StatusTempError: a signature that was present but
// could not be verified because of a DNS blip is weak evidence of
// legitimacy (a forger has no reason to sign at all), so it must not be
// penalised like a confirmed absence (StatusNone, +0.2) or forgery
// (StatusFail, +0.3).
func TestDecide_DKIMTempErrorScoresNothing(t *testing.T) {
	cfg := DefaultConfig()
	result := Result{DMARC: DMARCResult{Status: StatusNone}, DKIM: DKIMResult{Status: StatusTempError}}

	gotAction, gotScore := Decide(cfg, result)

	if gotScore != 0 {
		t.Errorf("Score = %v, want 0 (DKIM temperror must not be scored)", gotScore)
	}
	if gotAction != ActionAccept {
		t.Errorf("Action = %q, want %q", gotAction, ActionAccept)
	}
}

// TestDecide_DMARCPermErrorTipsPlainMailIntoQuarantine pins the arithmetic
// behind the score table's DMARC permerror row: a plain unsigned message
// from a domain with no SPF record scores 0.1 + 0.2 = 0.3 and is accepted —
// that describes a lot of legitimate small-sender mail. A malformed From
// header (DMARC.Status == permerror, +0.3) on top of the same message takes
// the total to 0.6, over QuarantineAt (0.5), so it is tagged instead of
// silently accepted or bounced.
func TestDecide_DMARCPermErrorTipsPlainMailIntoQuarantine(t *testing.T) {
	cfg := DefaultConfig()
	result := Result{
		DMARC: DMARCResult{Status: StatusPermError},
		SPF:   SPFResult{Status: StatusNone},
		DKIM:  DKIMResult{Status: StatusNone},
	}

	gotAction, gotScore := Decide(cfg, result)

	const want = 0.3 + 0.2 + 0.1
	if gotScore != want {
		t.Fatalf("Score = %v, want %v (0.3 permerror + 0.1 spf none + 0.2 dkim none)", gotScore, want)
	}
	if gotAction != ActionQuarantine {
		t.Fatalf("Action = %q, want %q", gotAction, ActionQuarantine)
	}
}

// TestDecide_DMARCPermErrorVsNoneNotTreatedAlike proves DMARC permerror
// (message could not be evaluated — malformed From) and DMARC none (domain
// publishes no DMARC record — ordinary) produce different scores and
// different actions for the same underlying message, even though both fall
// through the ladder's policy rules (4-6) to the score.
func TestDecide_DMARCPermErrorVsNoneNotTreatedAlike(t *testing.T) {
	cfg := DefaultConfig()
	base := Result{SPF: SPFResult{Status: StatusNone}, DKIM: DKIMResult{Status: StatusNone}}

	permerror := base
	permerror.DMARC = DMARCResult{Status: StatusPermError}
	permAction, permScore := Decide(cfg, permerror)

	none := base
	none.DMARC = DMARCResult{Status: StatusNone}
	noneAction, noneScore := Decide(cfg, none)

	if permScore == noneScore {
		t.Fatalf("DMARC permerror and none produced the same score (%v) — permerror must add its +0.3", permScore)
	}
	if permAction == noneAction {
		t.Fatalf("DMARC permerror (%v) and none (%v) produced the same action %q — the arithmetic should push permerror over QuarantineAt", permScore, noneScore, permAction)
	}
	if noneAction != ActionAccept {
		t.Errorf("DMARC none: Action = %q, want %q", noneAction, ActionAccept)
	}
	if permAction != ActionQuarantine {
		t.Errorf("DMARC permerror: Action = %q, want %q", permAction, ActionQuarantine)
	}
}

// TestDecide_ScoreAlwaysComputedEvenWhenRuleFires proves the score is
// stored even when a rule above 13 decided the action — here, rule 5's
// policy (DMARC fail, p=reject, RejectOnPolicy true) rejects the message
// regardless of how the score comes out, but the score must still reflect
// the real, non-zero signal so operators can tune thresholds against real
// traffic.
func TestDecide_ScoreAlwaysComputedEvenWhenRuleFires(t *testing.T) {
	cfg := DefaultConfig()
	cfg.RejectOnPolicy = true
	result := Result{
		DMARC: DMARCResult{Status: StatusFail, Policy: policyReject, Percent: 100}, // rule 5 decides the action
		SPF:   SPFResult{Status: StatusFail},                                       // +0.5
		DKIM:  DKIMResult{Status: StatusFail},                                      // +0.3
	}

	gotAction, gotScore := Decide(cfg, result)

	if gotAction != ActionReject {
		t.Fatalf("Action = %q, want %q (rule 5)", gotAction, ActionReject)
	}
	const want = 0.5 + 0.3
	if gotScore != want {
		t.Fatalf("Score = %v, want %v — score must be computed even though rule 4 decided the action", gotScore, want)
	}
}

// TestDecide_ScoreClampedAtCeiling proves a combination of signals whose raw
// sum exceeds 1 is reported as exactly 1.0, not the raw sum.
func TestDecide_ScoreClampedAtCeiling(t *testing.T) {
	cfg := DefaultConfig()
	cfg.DNSBLRejectAt = 100 // keep rule 1 from intercepting; this test is about the score, not the ladder
	result := Result{
		DMARC: DMARCResult{Status: StatusPermError},                                          // +0.3
		SPF:   SPFResult{Status: StatusFail},                                                 // +0.5
		DKIM:  DKIMResult{Status: StatusFail},                                                // +0.3
		DNSBL: DNSBLResult{Status: StatusFail, Listings: []string{"a.example", "b.example"}}, // +0.8
	} // raw sum: 1.9

	_, gotScore := Decide(cfg, result)

	if gotScore != 1.0 {
		t.Fatalf("Score = %v, want 1.0 (clamped ceiling)", gotScore)
	}
}

// TestDecide_ScoreClampedAtFloor proves a message with no adverse signal at
// all scores exactly 0, not something negative.
func TestDecide_ScoreClampedAtFloor(t *testing.T) {
	cfg := DefaultConfig()
	result := Result{} // zero value: no signal on any check

	gotAction, gotScore := Decide(cfg, result)

	if gotScore != 0 {
		t.Fatalf("Score = %v, want 0 (clamped floor)", gotScore)
	}
	if gotAction != ActionAccept {
		t.Fatalf("Action = %q, want %q", gotAction, ActionAccept)
	}
}

// TestDecide_RejectOnPolicyGatesRejectFromDMARCRspamdAndScore pins the
// property that RejectOnPolicy=false never produces ActionReject out of
// rule 5 (a domain's own published p=reject), rule 10 (rspamd's reject
// verdict), or rule 13 (the local score), and RejectOnPolicy=true does, for
// the same underlying result in each case.
func TestDecide_RejectOnPolicyGatesRejectFromDMARCRspamdAndScore(t *testing.T) {
	cfgOff := DefaultConfig() // RejectOnPolicy: false
	cfgOn := cfgOff
	cfgOn.RejectOnPolicy = true

	t.Run("rule5_dmarc_fail_p_reject", func(t *testing.T) {
		result := Result{DMARC: DMARCResult{Status: StatusFail, Policy: policyReject, Percent: 100}}

		if action, _ := Decide(cfgOff, result); action == ActionReject {
			t.Errorf("RejectOnPolicy=false produced ActionReject, want ActionQuarantine")
		}
		if action, _ := Decide(cfgOn, result); action != ActionReject {
			t.Errorf("RejectOnPolicy=true: Action = %q, want %q", action, ActionReject)
		}
	})

	t.Run("rule10_rspamd_reject_verdict", func(t *testing.T) {
		// rspamd's reject verdict must not bypass RejectOnPolicy and
		// produce ActionReject regardless of this setting.
		result := Result{
			DMARC:  DMARCResult{Status: StatusNone},
			Rspamd: RspamdResult{Status: StatusFail, Action: "reject"},
		}

		if action, _ := Decide(cfgOff, result); action == ActionReject {
			t.Errorf("RejectOnPolicy=false produced ActionReject, want ActionQuarantine")
		}
		if action, _ := Decide(cfgOn, result); action != ActionReject {
			t.Errorf("RejectOnPolicy=true: Action = %q, want %q", action, ActionReject)
		}
	})

	t.Run("rule13_score_at_or_above_rejectat", func(t *testing.T) {
		result := Result{
			DMARC: DMARCResult{Status: StatusNone},
			SPF:   SPFResult{Status: StatusFail},                                    // +0.5
			DNSBL: DNSBLResult{Status: StatusFail, Listings: []string{"a.example"}}, // +0.4, total 0.9 == RejectAt
		}

		if action, _ := Decide(cfgOff, result); action == ActionReject {
			t.Errorf("RejectOnPolicy=false produced ActionReject, want ActionQuarantine")
		}
		if action, _ := Decide(cfgOn, result); action != ActionReject {
			t.Errorf("RejectOnPolicy=true: Action = %q, want %q", action, ActionReject)
		}
	})
}

// TestDecide_OrderingDNSBLRejectBeatsDMARCPass proves the ladder is
// evaluated top-down and stops at the first match, not by whichever rule's
// condition is "most specific" or by the last one evaluated: a DMARC pass
// with two DNSBL listings (default DNSBLRejectAt) satisfies rule 1
// (DNSBL reject threshold), rule 2 (DMARC pass + >=1 listing) and rule 4
// (bare DMARC pass) all at once. Only rule 1's Reject must win.
func TestDecide_OrderingDNSBLRejectBeatsDMARCPass(t *testing.T) {
	cfg := DefaultConfig() // DNSBLRejectAt: 2
	result := Result{
		DMARC: DMARCResult{Status: StatusPass},
		DNSBL: DNSBLResult{Status: StatusFail, Listings: []string{"zen.spamhaus.org", "b.barracudacentral.org"}},
	}

	gotAction, _ := Decide(cfg, result)

	if gotAction != ActionReject {
		t.Fatalf("Action = %q, want %q — rule 1 must win over rules 2 and 4", gotAction, ActionReject)
	}
}

// TestDecide_DNSBLRejectAtZeroDoesNotRejectEveryMessage pins rule 1's
// guard: len(nil) >= 0 is true, so rule 1's condition without a
// cfg.DNSBLRejectAt > 0 guard would match every message — including one
// with zero listings and no adverse signal at all — whenever
// DNSBLRejectAt is 0. DefaultConfig sets it to 2, but 0 becomes reachable
// the moment an operator spells "disabled" as 0, or an unset environment
// variable defaults to Go's int zero value.
func TestDecide_DNSBLRejectAtZeroDoesNotRejectEveryMessage(t *testing.T) {
	cfg := DefaultConfig()
	cfg.DNSBLRejectAt = 0
	result := Result{DMARC: DMARCResult{Status: StatusNone}} // no adverse signal at all, zero listings

	gotAction, _ := Decide(cfg, result)

	if gotAction == ActionReject {
		t.Fatalf("Action = %q with DNSBLRejectAt=0 and zero listings — rule 1 fired on len(nil) >= 0", gotAction)
	}
	if gotAction != ActionAccept {
		t.Fatalf("Action = %q, want %q", gotAction, ActionAccept)
	}
}

// TestDecide_DKIMTempErrorReachesRule8ThroughDMARCPropagation pins the path
// a DKIM temperror takes to a defer, and documents why rule 9 in action.go
// deliberately does not check r.DKIM.Status == StatusTempError itself.
//
// CheckDMARC (dmarc.go) already promotes a DKIM (or SPF) temperror into
// DMARCResult.Status == StatusTempError whenever neither identifier
// aligned. So the shape Decide actually receives for "DKIM couldn't be
// checked, and DMARC found a record but nothing aligned" is DMARC.Status ==
// StatusTempError, which rule 8 already catches; rule 9 never needs to see
// DKIM at all. Adding `|| r.DKIM.Status == StatusTempError` to rule 9 — the
// "obvious" fix for a reader who only reads rule 9 and not dmarc.go — would
// be redundant on this path, and actively harmful on a message from a
// domain with no DMARC record (DMARC.Status == StatusNone skips rule 8
// entirely): it would defer that message every time one DKIM signature's
// key lookup blips, for a domain that made no claim about DKIM alignment at
// all.
func TestDecide_DKIMTempErrorReachesRule8ThroughDMARCPropagation(t *testing.T) {
	cfg := DefaultConfig()
	// The shape CheckDMARC actually produces when DKIM temp-errors and
	// neither identifier aligned: DMARCResult.Status carries the
	// temperror, not DKIMResult.Status being consulted directly here.
	result := Result{
		DMARC: DMARCResult{Status: StatusTempError},
		DKIM:  DKIMResult{Status: StatusTempError},
	}

	gotAction, _ := Decide(cfg, result)

	if gotAction != ActionTempFail {
		t.Fatalf("Action = %q, want %q (via rule 8, not a DKIM check in rule 9)", gotAction, ActionTempFail)
	}
}

// TestDecide_DNSBLTempErrorDoesNotDeferDelivery pins what rule 9 leaves
// out: unlike SPF (rule 9), a DNSBL StatusTempError must never reach
// ActionTempFail. DNSBL contributes to computeScore, not to any policy
// decision, and contributes at most 0.4 of a possible 1.0 — its
// unavailability should leave that contribution absent from the score, not
// defer (451) every message that happens to touch it. If rule 9 checked
// it, a blocklist provider's ordinary "you're being rate-limited" reply
// could turn every message into a defer.
func TestDecide_DNSBLTempErrorDoesNotDeferDelivery(t *testing.T) {
	cfg := DefaultConfig()
	result := Result{
		DMARC: DMARCResult{Status: StatusNone},
		SPF:   SPFResult{Status: StatusNone},  // +0.1
		DKIM:  DKIMResult{Status: StatusNone}, // +0.2
		DNSBL: DNSBLResult{Status: StatusTempError, Err: "dnsbl: zen.spamhaus.org: simulated temporary failure"},
	}

	gotAction, gotScore := Decide(cfg, result)

	if gotAction == ActionTempFail {
		t.Fatalf("Action = %q — a DNSBL outage must not defer delivery", gotAction)
	}
	if gotAction != ActionAccept {
		t.Fatalf("Action = %q, want %q", gotAction, ActionAccept)
	}
	if gotScore != 0.3 {
		t.Fatalf("Score = %v, want 0.3 (0.1 spf none + 0.2 dkim none; a temp-failed DNSBL contributes nothing)", gotScore)
	}
}

// TestDecide_RspamdTempErrorNeverDefersDelivery pins, at the Decide level,
// that rspamd can never defer mail: unlike every other check, an rspamd
// StatusTempError must never reach rule 9's ActionTempFail — an optional
// filter that could not be reached has no opinion at all, and Decide falls
// straight through to whatever the rest of the ladder (here, rule 15's
// default accept) decides. Rule 9's condition deliberately does not mention
// r.Rspamd.Status; this test is what fails if a future edit adds it.
func TestDecide_RspamdTempErrorNeverDefersDelivery(t *testing.T) {
	cfg := DefaultConfig()
	result := Result{
		DMARC:  DMARCResult{Status: StatusNone},
		SPF:    SPFResult{Status: StatusNone},  // +0.1
		DKIM:   DKIMResult{Status: StatusNone}, // +0.2
		Rspamd: RspamdResult{Status: StatusTempError, Err: "rspamd: request: dial tcp: connection refused"},
	}

	gotAction, gotScore := Decide(cfg, result)

	if gotAction == ActionTempFail {
		t.Fatalf("Action = %q — an rspamd failure must never defer delivery", gotAction)
	}
	if gotAction != ActionAccept {
		t.Fatalf("Action = %q, want %q", gotAction, ActionAccept)
	}
	if gotScore != 0.3 {
		t.Fatalf("Score = %v, want 0.3 (0.1 spf none + 0.2 dkim none; rspamd temperror contributes nothing)", gotScore)
	}
}

// TestDecide_OrderingDMARCPassWithRspamdRejectQuarantinesNotAccepts pins
// rule 3's place ahead of rule 4. A DMARC pass (rule 4) that accepted a
// message outright regardless of rspamd's verdict, even rspamd's strongest
// one, would make rspamd inert against a spammer-registered domain
// publishing its own aligned SPF/DKIM/DMARC (see rule 3's own doc comment
// in action.go). The correct behaviour is rule 3: a DMARC pass with an
// adverse rspamd verdict quarantines, not accepts. The scenario this test
// documents (does rspamd's opinion reach a DMARC-passing message at all)
// is exactly what needs guarding against regressing.
func TestDecide_OrderingDMARCPassWithRspamdRejectQuarantinesNotAccepts(t *testing.T) {
	cfg := DefaultConfig()
	result := Result{
		DMARC:  DMARCResult{Status: StatusPass},
		Rspamd: RspamdResult{Status: StatusFail, Action: "reject"},
	}

	gotAction, _ := Decide(cfg, result)

	if gotAction != ActionQuarantine {
		t.Fatalf("Action = %q, want %q — a DMARC pass with an adverse rspamd verdict must quarantine (rule 3), not accept (rule 4) or reject", gotAction, ActionQuarantine)
	}
}

// TestDecide_OrderingRspamdRejectBeatsLocalScore pins the other half of
// rspamd's place in the ladder: rspamd's reject verdict must not be
// overridden by a marginal local score below QuarantineAt. RejectOnPolicy
// is set true here so rspamd's reject verdict actually manifests as
// ActionReject (it is gated the same way a domain's own p=reject is gated)
// — with it left false the verdict would quarantine instead (rule 11),
// which would prove nothing about ordering. The score here (0) would fall
// through rules 13-14 to rule 15's accept if rspamd weren't consulted first
// — proving rule 10 actually sits ahead of the score-based rules, not just
// that it exists somewhere in the switch.
func TestDecide_OrderingRspamdRejectBeatsLocalScore(t *testing.T) {
	cfg := DefaultConfig()
	cfg.RejectOnPolicy = true
	result := Result{
		DMARC:  DMARCResult{Status: StatusNone},
		SPF:    SPFResult{Status: StatusPass}, // scores nothing
		Rspamd: RspamdResult{Status: StatusFail, Action: "reject"},
	}

	gotAction, _ := Decide(cfg, result)

	if gotAction != ActionReject {
		t.Fatalf("Action = %q, want %q — rspamd's reject must win over a low local score (rule 10 before rules 13-15)", gotAction, ActionReject)
	}
}

// TestDecide_OrderingDMARCQuarantinePolicyBeatsRspamdReject pins the middle
// case of rspamd's place in the ladder, which the two ordering tests above
// don't cover: they use DMARC.Status == StatusPass (rule 3/4) and
// StatusNone (falls through to the score), but "advisory, not
// authoritative" is specifically a claim about what the sending domain
// *published as policy* — DMARC rules 5-7, not just a pass.
//
// Here the domain published p=reject, but this deployment's RejectOnPolicy
// is false, so rule 6 quarantines rather than rejects it (DefaultConfig's
// conservative default). rspamd separately says "reject" with high
// confidence. If a future refactor ever moved the rspamd rules above rules
// 5-7, this exact message — one an operator deliberately chose only to
// quarantine, not bounce, on unenforced policy — would instead be rejected
// on a third party's opinion, with nothing failing to signal the change.
func TestDecide_OrderingDMARCQuarantinePolicyBeatsRspamdReject(t *testing.T) {
	cfg := DefaultConfig() // RejectOnPolicy: false
	result := Result{
		DMARC:  DMARCResult{Status: StatusFail, Policy: policyReject, Percent: 100},
		Rspamd: RspamdResult{Status: StatusFail, Action: "reject"},
	}

	gotAction, _ := Decide(cfg, result)

	if gotAction != ActionQuarantine {
		t.Fatalf("Action = %q, want %q — an unenforced p=reject policy (rule 6) must outrank rspamd's opinion (rules 10-11), not be escalated to Reject by it", gotAction, ActionQuarantine)
	}
}

// From the message to the verdict: a sender spoofing a domain that
// publishes p=reject, who passes SPF for their own domain and adds a second
// From for it. However that second From is written, the message is not
// accepted as if it were clean.
func TestDecide_ASecondFromDoesNotBuyAnAcceptForASpoofedSender(t *testing.T) {
	f := &fakeResolver{txt: map[string][]string{
		"_dmarc.bank.example": {"v=DMARC1; p=reject"},
		"_dmarc.evil.example": {"v=DMARC1; p=none"},
	}}
	spf := SPFResult{Status: StatusPass, Domain: "evil.example"}
	dkim := DKIMResult{Status: StatusPass, Signatures: []DKIMSignature{{Domain: "evil.example", Status: StatusPass}}}

	for name, header := range map[string]string{
		"a plain second From":           "From: ceo@bank.example\r\nFrom: a@evil.example\r\n",
		"one with space before a colon": "From: ceo@bank.example\r\nFrom : a@evil.example\r\n",
		"one folded from its colon":     "From: ceo@bank.example\r\nFrom\r\n : a@evil.example\r\n",
		"one behind a carriage return":  "From: ceo@bank.example\r\nSubject: x\rFrom: a@evil.example\r\n",
		"the spoofed one hidden":        "From : ceo@bank.example\r\nFrom: a@evil.example\r\n",
	} {
		t.Run(name, func(t *testing.T) {
			in := Input{Raw: []byte(header + "Subject: hi\r\n\r\nbody\r\n")}
			cfg := DefaultConfig()
			r := Result{SPF: spf, DKIM: dkim}
			r.DMARC = CheckDMARC(context.Background(), f, cfg, in, spf, dkim)

			action, _ := Decide(cfg, r)

			if action == ActionAccept {
				t.Fatalf("accepted, with DMARC %q for %q", r.DMARC.Status, r.DMARC.FromDomain)
			}
		})
	}

	// With the one From it is what it always was: a failure of the
	// spoofed domain's own policy.
	in := Input{Raw: []byte("From: ceo@bank.example\r\nSubject: hi\r\n\r\nbody\r\n")}
	cfg := DefaultConfig()
	r := Result{SPF: spf, DKIM: dkim}
	r.DMARC = CheckDMARC(context.Background(), f, cfg, in, spf, dkim)
	if r.DMARC.Status != StatusFail {
		t.Fatalf("DMARC = %q, want fail", r.DMARC.Status)
	}
	if action, _ := Decide(cfg, r); action != ActionQuarantine {
		t.Fatalf("Action = %q, want quarantine (p=reject, reject on policy off)", action)
	}
}
