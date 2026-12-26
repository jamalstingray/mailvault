package verify

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
)

// CheckRspamd asks an rspamd instance for its opinion of the message: the
// optional, external content filter. Every other check in this package is
// DNS-only and on by default; this one is neither — client and url are both
// nil/empty whenever VERIFY_RSPAMD_URL is unset (see Verifier.Verify, which
// is the only production caller), and CheckRspamd itself refuses to guess
// at a request in that case too, rather than trusting every caller to have
// checked first.
//
// client is the one HTTP client this package uses, and this call is the one
// place the message leaves the process before it is delivered: the raw
// bytes are POSTed to url's /checkv2 as the request body, with the
// connecting IP, the HELO name and the envelope sender as headers. url is
// the operator's own configuration, never something a message can
// influence, which is why the client is a plain http.Client and not the
// egress-restricted one used for endpoints: rspamd normally runs on a
// private address. The client carries the timeout (Verifier.New sets it to
// cfg.RspamdTimeout, and Verify bounds the call with a context of the same
// length); nothing here retries, and nothing here logs or stores the
// message.
func CheckRspamd(ctx context.Context, client *http.Client, url string, in Input) RspamdResult {
	if client == nil || url == "" {
		return RspamdResult{}
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost,
		strings.TrimRight(url, "/")+"/checkv2", bytes.NewReader(in.Raw))
	if err != nil {
		// Only a malformed url (or a bad ctx) reaches this branch;
		// url is operator configuration, not attacker input, but a broken
		// build must still degrade to "no opinion" like every other failure
		// mode here, not panic or bubble an error up through Verify, which
		// has none to give (verify.go's own doc comment).
		return RspamdResult{Status: StatusTempError, Err: "rspamd: building request: " + err.Error()}
	}
	req.Header.Set("Content-Type", "application/octet-stream")
	if in.RemoteIP != nil {
		req.Header.Set("Ip", in.RemoteIP.String())
	}
	if in.HeloDomain != "" {
		req.Header.Set("Helo", in.HeloDomain)
	}
	if in.MailFrom != "" {
		req.Header.Set("From", in.MailFrom)
	}

	resp, err := client.Do(req)
	if err != nil {
		// Connection refused, DNS failure on the rspamd host, or ctx's own
		// deadline (client's caller — Verify — bounds this with its own,
		// shorter timeout) all land here identically: an
		// optional filter that could not be reached has no opinion, full
		// stop. This is the asymmetry the whole file exists to get right —
		// see Decide's rspamd rule in action.go for the other half of it.
		return RspamdResult{Status: StatusTempError, Err: "rspamd: request: " + err.Error()}
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		return RspamdResult{Status: StatusTempError, Err: fmt.Sprintf("rspamd: unexpected status %d", resp.StatusCode)}
	}

	// rspamdResponse decodes only the two fields allowed to survive past
	// this function: a score and a coarse action. rspamd's full response
	// also carries a "symbols" map naming every rule that fired, several of
	// which quote the triggering text verbatim (e.g. BAYES_SPAM's options
	// list, URL-matching rules' matched URLs) — content-derived data this
	// server must not keep. Decoding into a struct that simply has no
	// field for "symbols" (rather than into a map[string]any and picking two
	// keys back out) means there is no value anywhere in this function that
	// ever holds that data — nothing to forget to strip before it reaches
	// RspamdResult, because it was never captured in the first place.
	// rspamdMaxResponseBytes bounds the read: VERIFY_RSPAMD_URL is operator
	// configuration, not attacker input, but a misbehaving rspamd — or a URL
	// accidentally pointed at an unrelated service that happens to answer
	// 200 with an unbounded body — must not be able to drive an unbounded
	// allocation on a path that runs once per inbound message. A real
	// /checkv2 response is a small JSON object (score, action, a handful of
	// symbol names); 1 MiB is generous headroom over that while still being
	// nowhere near SMTP_MAX_MESSAGE_BYTES' own default, so this can never
	// itself become the pipeline's memory bottleneck.
	var parsed rspamdResponse
	if err := json.NewDecoder(io.LimitReader(resp.Body, rspamdMaxResponseBytes)).Decode(&parsed); err != nil {
		return RspamdResult{Status: StatusTempError, Err: "rspamd: decoding response: " + err.Error()}
	}

	return RspamdResult{
		Status: rspamdStatus(parsed.Action),
		Score:  parsed.Score,
		Action: parsed.Action,
	}
}

// rspamdMaxResponseBytes caps how much of rspamd's /checkv2 response body
// CheckRspamd will read before giving up (see its use in CheckRspamd, above).
const rspamdMaxResponseBytes = 1 << 20 // 1 MiB

// rspamdResponse is deliberately minimal — see CheckRspamd's doc comment on
// why "symbols" and every other field rspamd's /checkv2 response carries
// (message-id, thresholds, DKIM/SPF re-checks, milter headers, ...) has no
// place here. encoding/json silently ignores JSON object keys with no
// matching struct field, which is exactly the behaviour this relies on.
type rspamdResponse struct {
	Score  float64 `json:"score"`
	Action string  `json:"action"`
}

// rspamdStatus maps rspamd's action vocabulary onto this package's shared
// Status vocabulary, so Decide's rspamd rule (action.go) can be written
// against Status like every other check instead of hardcoding rspamd's
// strings into the ladder.
//
//   - "reject" is rspamd's own high-confidence spam verdict: StatusFail,
//     the same status a forged DKIM signature or a DMARC-failing message
//     gets.
//
//   - "add header", "rewrite subject" and "soft reject" all mean rspamd
//     found the message suspicious but not certain enough to reject
//     outright — the same shape as SPF's softfail (a domain publishing
//     ~all: "probably not us, but don't bounce it"). Mapped to
//     StatusSoftFail.
//
//   - "greylist" has no home in this pipeline, but not for a technical
//     reason: a well-formed "greylist" verdict is not a failed call, and
//     rspamd tracks its own greylist triplets server-side, so MailVault
//     having no triplet store of its own would not block honouring it.
//
//     The reason is that this server does not greylist: an actual greylist
//     — accept nothing yet, ask the sending MTA to retry later — delays a
//     first-time sender by minutes, which breaks the flagship use case of
//     an agent waiting on a confirmation email. That holds regardless of
//     whose infrastructure tracks the triplets, so honouring "greylist" as
//     a delay is out even though rspamd could technically supply one. Given
//     that, the closest available analogue is the same StatusSoftFail as
//     "add header": tag the message as suspicious via Decide's advisory
//     quarantine rather than either silently accepting it (losing the
//     signal entirely) or rejecting it (treating "unproven" as "confirmed
//     spam", which greylisting itself never claims).
//
//   - "no action" is rspamd's clean bill of health: StatusPass.
//
//   - anything else — a future rspamd action this package doesn't know
//     about, or an empty string from a malformed-but-valid-JSON response —
//     is StatusNeutral, this package's existing vocabulary for "the check
//     ran and asserted nothing" (see spf.go's identical treatment of SPF's
//     ?all). Guessing at an unrecognised verdict is worse than having none.
func rspamdStatus(action string) Status {
	switch action {
	case "reject":
		return StatusFail
	case "add header", "rewrite subject", "soft reject", "greylist":
		return StatusSoftFail
	case "no action":
		return StatusPass
	default:
		return StatusNeutral
	}
}
