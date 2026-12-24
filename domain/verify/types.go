// Package verify holds the business logic for MailVault's anti-spam pipeline
// : SPF, DKIM, DMARC and DNSBL checks, the decision that turns their
// outcomes into an Action, and the Authentication-Results header.
//
// The package knows nothing about SMTP and nothing about SQL — it defines the
// DNS interface it needs (Resolver) at its own boundary, and returns domain
// types that the protocol layer (app/smtpd) maps onto reply codes and headers.
// That is the point of the split: the resolver behind Resolver, or the
// protocol layer in front of it, can change without touching this package.
//
// This file, together with config.go and resolver.go, is the foundation Tasks
// 4 through 9 build on: it contains no verification logic of its own, only the
// shared types, config and DNS contract every check is written against.
package verify

import (
	"net"
)

// Action is what the SMTP layer should do with the message.
type Action string

const (
	ActionAccept     Action = "accept"
	ActionQuarantine Action = "quarantine"
	ActionReject     Action = "reject"
	ActionTempFail   Action = "tempfail"
)

// Status is the outcome of one check. The values are the RFC 7208 §8 /
// RFC 8601 names, so they can be used directly in an Authentication-Results
// header and stored verbatim in auth_results, with no mapping table between
// "what the check decided" and "what gets written down".
type Status string

const (
	StatusNone      Status = "none"
	StatusNeutral   Status = "neutral"
	StatusPass      Status = "pass"
	StatusFail      Status = "fail"
	StatusSoftFail  Status = "softfail"
	StatusPolicy    Status = "policy"
	StatusTempError Status = "temperror"
	StatusPermError Status = "permerror"
)

// Input is everything the pipeline needs. It is assembled by the SMTP layer
// from the envelope and the raw message.
type Input struct {
	// RemoteIP is the peer's address, unmasked. The rate limiter buckets
	// IPv6 by /64; SPF and DNSBL need the exact address.
	RemoteIP net.IP
	// HeloDomain is the argument the client gave to EHLO/HELO.
	HeloDomain string
	// MailFrom is the envelope sender (RFC5321.MailFrom). May be empty for
	// a bounce, which is legal and must not be treated as a failure.
	MailFrom string
	// Raw is the complete RFC822 message. Verification may read it; nothing
	// derived from it may be stored, logged, or returned in an SMTP reply.
	Raw []byte
}

// SPFResult, DKIMResult, DMARCResult, DNSBLResult are the per-check outcomes.
type SPFResult struct {
	Status Status
	Domain string // the domain whose policy was evaluated
	Err    string // diagnostic only; never returned to the peer
}

type DKIMResult struct {
	Status     Status // pass if at least one signature verified
	Signatures []DKIMSignature
	Err        string
}

type DKIMSignature struct {
	Domain string
	Status Status
}

// The DMARCResult.Policy values. Declared as constants — rather than left as
// bare string literals at each comparison site in action.go — so the full
// set is greppable in one place, and so a typo referencing one of these
// constants (e.g. policyRjeect) is an "undefined identifier" compile error.
// A typo in a bare string literal ("rejcet") compiles fine either way and
// silently disables whichever ladder rule used it, caught only by that
// rule's own test, if it has one.
const (
	policyNone       = "none"
	policyQuarantine = "quarantine"
	policyReject     = "reject"
)

type DMARCResult struct {
	Status      Status
	Policy      string // policyNone | policyQuarantine | policyReject; empty when no record
	Percent     int    // resolved; 100 when the record omits pct
	SPFAligned  bool
	DKIMAligned bool
	FromDomain  string // RFC5322.From domain, used for alignment
	Err         string
}

type DNSBLResult struct {
	// Listings names each blocklist that listed the IP or the domain.
	Listings []string
	Status   Status // pass when unlisted, fail when listed, temperror on lookup failure
	Err      string
}

// RspamdResult is L3's outcome: the optional, external content filter that
// replaces the deleted content scorer. Unlike the other three
// Result fields, RspamdResult's zero value is meaningful on its own — it is
// exactly what a message carries when RSPAMD_URL is unset (Status ""
// matches none of the Status constants Decide checks for), so no separate
// "was rspamd configured" flag is needed anywhere downstream.
//
// Deliberately absent: anything from rspamd's "symbols" map. rspamd's
// matched symbols are its equivalent of the spam-word lists content.go was
// deleted for — some of them quote the message content that triggered them
// — so only the two fields below, a score and a coarse action, are ever
// decoded out of its response. See rspamd.go's rspamdResponse.
type RspamdResult struct {
	Status Status  // pass | softfail | fail | temperror, mapped from Action; see rspamd.go's rspamdStatus
	Score  float64 // rspamd's own score, informational; not the pipeline's Result.Score
	Action string  // rspamd's raw verdict: "no action", "add header", "greylist", "reject", ...
	Err    string  // diagnostic only; never returned to the peer
}

// Result is the whole pipeline's output.
type Result struct {
	SPF    SPFResult
	DKIM   DKIMResult
	DMARC  DMARCResult
	DNSBL  DNSBLResult
	Rspamd RspamdResult
	Score  float64
	Action Action
}
