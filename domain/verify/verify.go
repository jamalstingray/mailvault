package verify

import (
	"context"
	"log/slog"
	"net/http"
	"sync"
)

// Verifier orchestrates the four DNS checks (SPF, DKIM, DMARC, DNSBL), the
// optional rspamd call and the decision (Decide) into one bounded call. It
// holds only its configuration, the shared DNS resolver, an optional rspamd
// HTTP client and a logger — no per-message state — so a single Verifier is
// safe to construct once at daemon startup and reused concurrently across
// every session and every message.
type Verifier struct {
	cfg Config
	r   Resolver
	log *slog.Logger

	// rspamdClient is the package's only HTTP client, and it talks to one
	// host: the rspamd instance the operator configured. It is nil whenever
	// cfg.RspamdURL is empty. New constructs it exactly once, rather than
	// lazily inside Verify, so that VERIFY_RSPAMD_URL unset means "no HTTP
	// client is ever constructed", not just "the client is never used":
	// there is no code path that can build one without cfg.RspamdURL
	// already being non-empty. See CheckRspamd for what is sent through it.
	rspamdClient *http.Client
}

// New builds a Verifier. r is the shared DNS resolver every check uses
// (resolver.go): production passes a *net.Resolver, tests pass a fake.
func New(cfg Config, r Resolver, log *slog.Logger) *Verifier {
	v := &Verifier{cfg: cfg, r: r, log: log}
	if cfg.RspamdURL != "" {
		// http.Client.Timeout is a second, belt-and-braces bound alongside
		// the context.WithTimeout Verify wraps every call in below — the
		// context is what actually gets enforced in practice (it's what lets
		// client.Do return promptly once cfg.RspamdTimeout elapses), but a
		// Client with no Timeout of its own would still hang past a context
		// cancellation on some connection-reuse edge cases, so both are set.
		v.rspamdClient = &http.Client{Timeout: cfg.RspamdTimeout}
	}
	return v
}

// Verify runs the pipeline for one message: SPF, DKIM and DNSBL — which have
// no ordering constraint between each other (they run concurrently below) —
// followed by DMARC, which consumes SPF's and DKIM's results for identifier
// alignment (dmarc.go) and therefore cannot start until both have finished,
// and finally Decide.
//
// Verify never returns an error. This is not an oversight to "complete"
// with an error path later: every DNS failure, parse failure or malformed
// input the four checks can encounter already resolves to a Status inside
// the Result they build — that is the entire reason the Status vocabulary
// (types.go) exists. A verification step with an error return the caller
// had to handle would, in practice, be handled by accepting the message
// unchecked whenever that error path was hit — turning a DNS hiccup or a
// malformed header into exactly the "spam pipeline outage worse than the
// spam" failure mode this package exists to avoid. There is nothing left
// for Verify itself to fail on, so it doesn't have an error to return.
func (v *Verifier) Verify(ctx context.Context, in Input) Result {
	// The whole pipeline — DNS included — is bounded by cfg.Timeout,
	// derived from the caller's ctx so that cancelling or expiring the
	// caller's own context cuts this short too, not just an internal
	// deadline of Verify's own. Every check already threads ctx through to
	// its DNS calls and reports StatusTempError when a lookup doesn't
	// return in time (dkim.go and dmarc.go's wrapDNSErr, dnsbl.go's own use
	// of it) — that is what turns an expired deadline into ActionTempFail
	// via Decide's rule 7/8, rather than into a silently-unfinished
	// StatusNone or StatusPass that would read as a clean bill of health.
	// This is deliberately not a case a "simplify to just use ctx" pass
	// should collapse away: an unfinished verification must never look
	// like a passed one — a message that sailed through unchecked during a
	// DNS outage is a worse failure than deferring a message the sending
	// MTA will simply retry.
	ctx, cancel := context.WithTimeout(ctx, v.cfg.Timeout)
	defer cancel()

	var spfRes SPFResult
	var dkimRes DKIMResult
	var dnsblRes DNSBLResult
	var rspamdRes RspamdResult

	// SPF, DKIM, DNSBL and (when configured) rspamd each write only to their
	// own local variable above, so there is no state shared between the
	// goroutines besides that write — wg.Wait() is the single
	// synchronization point, and it establishes a happens-before edge from
	// every write to the read of spfRes/dkimRes/dnsblRes/rspamdRes that
	// follows, regardless of which goroutine happens to finish first. That
	// is what keeps the result deterministic under `go test -race -count=N`:
	// completion order varies, but the values Verify reads back out never
	// do.
	var wg sync.WaitGroup
	wg.Add(3)
	go func() {
		defer wg.Done()
		spfRes = CheckSPF(ctx, v.r, v.cfg, in)
	}()
	go func() {
		defer wg.Done()
		dkimRes = CheckDKIM(ctx, v.r, v.cfg, in)
	}()
	go func() {
		defer wg.Done()
		dnsblRes = CheckDNSBL(ctx, v.r, v.cfg, in)
	}()

	// rspamd needs none of the other checks' results, so it runs alongside
	// them rather than after — but only when v.rspamdClient is non-nil,
	// which New guarantees is exactly when cfg.RspamdURL is non-empty. This
	// if is what keeps "rspamd unset costs nothing" true here, not just in
	// New: there is no fourth goroutine, no request, and rspamdRes is left
	// at its zero value.
	if v.rspamdClient != nil {
		wg.Add(1)
		go func() {
			defer wg.Done()
			// Bounded by cfg.RspamdTimeout, separately from and shorter
			// than the cfg.Timeout deadline ctx already carries —
			// context.WithTimeout takes the earlier of the two deadlines,
			// so a slow rspamd is cut off well before it could consume the
			// rest of the pipeline's budget.
			rspamdCtx, rspamdCancel := context.WithTimeout(ctx, v.cfg.RspamdTimeout)
			defer rspamdCancel()
			rspamdRes = CheckRspamd(rspamdCtx, v.rspamdClient, v.cfg.RspamdURL, in)
		}()
	}
	wg.Wait()

	// DMARC alignment needs SPF's and DKIM's actual outcomes (dmarc.go), so
	// it runs only once both are in hand — never concurrently with them,
	// and never before them.
	dmarcRes := CheckDMARC(ctx, v.r, v.cfg, in, spfRes, dkimRes)

	res := Result{SPF: spfRes, DKIM: dkimRes, DMARC: dmarcRes, DNSBL: dnsblRes, Rspamd: rspamdRes}
	res.Action, res.Score = Decide(v.cfg, res)

	// Nothing message-derived — no From, no subject, no body — is logged.
	// Only the outcome of each check, the numeric score, and the action are.
	// DMARCResult.FromDomain is a domain, never the display name or local
	// part (rfc5322FromDomain in dmarc.go strips both before either can
	// reach a Result at all), so logging it would technically be safe too —
	// but it adds nothing DMARC.Status doesn't already say for the purposes
	// this log line serves, so it's left out rather than logged "just in
	// case it's useful".
	v.log.Info("verify: pipeline complete",
		slog.String("action", string(res.Action)),
		slog.Float64("score", res.Score),
		slog.String("spf", string(res.SPF.Status)),
		slog.String("dkim", string(res.DKIM.Status)),
		slog.String("dmarc", string(res.DMARC.Status)),
		slog.String("dnsbl", string(res.DNSBL.Status)),
		slog.String("rspamd", string(res.Rspamd.Status)),
	)

	return res
}
