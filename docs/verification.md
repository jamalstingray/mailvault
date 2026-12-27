# How MailVault judges a message

Every message is verified once, when its body arrives at `DATA` and before it
is delivered anywhere. This page is for whoever runs the server: what is
checked, how the checks become one decision, what each decision does to the
message, and which settings change it. The code is `domain/verify`; the
decision itself is the `Decide` function in `domain/verify/action.go`, and
its rule numbers are the ones used here.

- [1. What is checked](#1-what-is-checked)
- [2. The four outcomes](#2-the-four-outcomes)
- [3. How the decision is made](#3-how-the-decision-is-made)
- [4. The score](#4-the-score)
- [5. rspamd](#5-rspamd)
- [6. Settings](#6-settings)
- [7. What it does not do, on purpose](#7-what-it-does-not-do-on-purpose)

## 1. What is checked

| Check | What it asks | Needs |
| ----- | ------------ | ----- |
| SPF (RFC 7208) | May the connecting IP send for the envelope sender's domain? For a bounce, which has no envelope sender, the HELO name is used. | DNS |
| DKIM (RFC 6376) | Does at least one signature on the message verify? At most `VERIFY_MAX_DKIM_SIGNATURES` are tried. | DNS |
| DMARC (RFC 7489) | Does the domain in the `From:` header align with a passing SPF or DKIM identity, and what policy did that domain publish? | DNS, and the SPF and DKIM results |
| DNSBL (RFC 5782) | Is the connecting IP, or the sender's domain, on a blocklist you configured? None is configured by default. | DNS |
| rspamd | What does your rspamd instance think of the content? Off unless `VERIFY_RSPAMD_URL` is set. | HTTP |

SPF, DKIM, DNSBL and rspamd run at the same time; DMARC runs when SPF and
DKIM are done. The whole thing is bounded by `VERIFY_TIMEOUT`.

A check that cannot finish does not count against the sender. A DNS failure
is reported as a temporary error, never as a failed check, so a resolver
outage cannot turn into a wrong rejection.

## 2. The four outcomes

| Outcome | SMTP reply | What happens to the message |
| ------- | ---------- | --------------------------- |
| accept | `250` | Delivered. |
| quarantine | `250` | Delivered, and tagged. A forwarded copy and a `raw` endpoint payload carry the header field `X-MailVault-Action: quarantine`; a `json` endpoint payload and an inbox message carry `"action": "quarantine"` in their `authentication` block. |
| reject | `550 5.7.1 Message rejected` | Not delivered. |
| tempfail | `451 4.3.0 Temporary failure, try again later` | Not delivered; the sending server retries. |

There is no quarantine folder. A quarantined message reaches its destination
like any other, with the tag on it, so that a wrong call costs a label and
not a lost message. What to do with the tag is the reader's choice: a mail
filter on the header, or a check in a receiver of `authentication.action` or,
for the `raw` format, of the same header field
(see [webhooks.md](webhooks.md#2-what-arrives)).

The rejection text is fixed. It never says which check failed, because that
would tell a spammer what to fix.

Whatever the outcome, a delivered message also carries an
`Authentication-Results` header (RFC 8601) with the SPF, DKIM and DMARC
results, under this server's `SMTP_HOSTNAME`. A header a sender put there
under the same name is renamed before ours is added, so it cannot be taken
for the real one. Blocklist results are not in that header: RFC 8601 has no
method for them.

The score and the outcome are logged for every message. Nothing from the
message's content is.

## 3. How the decision is made

The rules are tried in order and the first that matches decides. "Reject on
policy" is `VERIFY_REJECT_ON_POLICY`, which is off by default.

| Rule | When | Outcome |
| ---- | ---- | ------- |
| 1 | The sender is on at least `VERIFY_DNSBL_REJECT_AT` blocklists (2 by default) | reject |
| 2 | DMARC passes, but the sender is on a blocklist | quarantine |
| 3 | DMARC passes, but rspamd says reject, or finds the message suspicious | quarantine |
| 4 | DMARC passes | accept |
| 5 | DMARC fails, the domain publishes `p=reject` for all of its mail (`pct=100`), and reject on policy is on | reject |
| 6 | DMARC fails and the domain publishes `p=reject`, in any other case | quarantine |
| 7 | DMARC fails and the domain publishes `p=quarantine` | quarantine |
| 8 | DMARC could not be evaluated because of a DNS failure | tempfail |
| 9 | SPF could not be evaluated because of a DNS failure | tempfail |
| 10 | rspamd says reject, and reject on policy is on | reject |
| 11 | rspamd says reject | quarantine |
| 12 | rspamd finds the message suspicious | quarantine |
| 13 | The score is at least `VERIFY_REJECT_AT`, and reject on policy is on | reject |
| 14 | The score is at least `VERIFY_QUARANTINE_AT`, or the message has no single `From:` that could be checked | quarantine |
| 15 | Anything else | accept |

The reasoning behind the order:

- **DMARC is a policy, not a signal.** It is what the domain's owner asked
  receivers to do with mail that fails, so it is honoured as such (rules 5 to
  7) and is not averaged into a score. The score only decides for mail whose
  domain made no enforceable request: no DMARC record, or `p=none`.
- **A pass says who sent the message, not that they can be trusted.** A
  sender who authenticates perfectly and is on a blocklist, or whose message
  rspamd condemns, is what a compromised account or a spammer's own domain
  looks like. Rules 2 and 3 tag that mail instead of waving it through.
- **Nothing is bounced until you say so.** With the defaults the only
  outright rejection is rule 1, which cannot fire until you configure
  blocklists. Everything else that would reject quarantines instead, until
  `VERIFY_REJECT_ON_POLICY=true`. Turn it on once you have watched your own
  traffic.
- **A message nobody can name the sender of is never accepted as clean.**
  DMARC is about the domain in `From:`. A message with no `From:`, one that
  does not parse, one naming several mailboxes, or more than one `From:` has
  no such domain, and a second `From:` is exactly what someone would add to
  keep a spoofed domain's `p=reject` from being applied. A `From:` counts
  however it is written: with space or a line break before the colon, or
  after a bare CR or LF, since some mail programs read those as fields and
  show them. Such a message is quarantined by rule 14 even when everything
  else about it passes.
- **A third party's opinion ranks below the domain owner's.** rspamd is
  consulted after DMARC has had its say, and its reject is held to the same
  switch as a published `p=reject`.
- **A missing reputation answer does not delay mail.** A blocklist that
  cannot be reached, or that refuses the query, is left out of the score.
  SPF and DMARC are different: without them the message cannot be judged, so
  it is deferred (rules 8 and 9).

A domain rolling out `p=reject` gradually (`pct` below 100) is never
rejected on policy; it is quarantined by rule 6. Applying the policy to a
random share of the mail would make the decision depend on chance.

## 4. The score

A number from 0 to 1, built by adding what each result is worth and capped
at 1. It is only consulted by rules 13 and 14.

| Result | Adds |
| ------ | ---- |
| SPF fail | 0.5 |
| SPF softfail | 0.2 |
| SPF none or neutral (no record, or `?all`) | 0.1 |
| SPF record that cannot be evaluated (permerror) | 0.1 |
| DKIM signature present and failing | 0.3 |
| No DKIM signature | 0.2 |
| Each blocklist the sender is on | 0.4 |
| `From:` header missing, unparsable, present twice, or naming more than one mailbox | 0.3 |

A pass adds nothing, and so does a DKIM signature whose key could not be
fetched.

Two worked cases with the default thresholds (quarantine at 0.5, reject at
0.9):

- An unsigned message from a domain with no SPF record scores 0.1 + 0.2 =
  0.3 and is accepted. That is ordinary mail from a small sender.
- The same message with a `From:` header that cannot be parsed scores 0.6
  and is quarantined. It would be at any score: rule 14 does not leave that
  case to the arithmetic.

Turning a check off does not remove its row: a disabled SPF or DKIM check
reports "none", which scores as above. `VERIFY_ENABLE_DMARC` therefore needs
at least one of SPF and DKIM enabled, and the server refuses to start
otherwise.

## 5. rspamd

rspamd is the one check that looks at content, and the one place a message
leaves the server before it is delivered. It is off until
`VERIFY_RSPAMD_URL` names your instance.

- **What is sent.** The whole message, as it arrived, in a `POST` to
  `<VERIFY_RSPAMD_URL>/checkv2`, with the connecting IP, the HELO name and
  the envelope sender in the `Ip`, `Helo` and `From` headers. Point it at an
  rspamd you run, over a network you trust: the request is not encrypted
  unless the URL is `https`, and no credentials are sent.
- **What is kept.** rspamd's score and its action, nothing else. The list of
  rules that fired is not read, because some of them quote the message.
- **How it is read.** `reject` is a failed check. `add header`,
  `rewrite subject`, `soft reject` and `greylist` mean suspicious. `no
  action` is a pass. Anything else counts as no opinion.
- **When it fails.** No answer within `VERIFY_RSPAMD_TIMEOUT`, a status
  other than 200, or a reply that is not the expected JSON all mean no
  opinion: the message is judged on the other checks. A broken rspamd never
  delays or rejects mail. There is no retry.

`VERIFY_RSPAMD_TIMEOUT` must be shorter than `VERIFY_TIMEOUT`, so that a slow
rspamd cannot use up the time the DNS checks need.

## 6. Settings

All are environment variables of `mailvaultd`. Invalid values stop the
server at startup with a message naming the variable.

| Variable | Default | Meaning |
| -------- | ------- | ------- |
| `VERIFY_ENABLE_SPF` | `true` | Run the SPF check. |
| `VERIFY_ENABLE_DKIM` | `true` | Run the DKIM check. |
| `VERIFY_ENABLE_DMARC` | `true` | Run the DMARC check. Needs SPF or DKIM enabled. |
| `VERIFY_ENABLE_DNSBL` | `true` | Run the blocklist check. It does nothing until a zone is configured. |
| `VERIFY_DNSBL_ZONES` | empty | Comma-separated blocklist zones queried for the connecting IP, such as `zen.spamhaus.org`. Check the provider's terms: most restrict free use. |
| `VERIFY_DNSBL_DOMAIN_ZONES` | empty | Comma-separated blocklist zones queried for the sender's domain. |
| `VERIFY_DNSBL_REJECT_AT` | `2` | How many blocklists must list the sender for rule 1 to reject. Must be positive. |
| `VERIFY_MAX_DKIM_SIGNATURES` | `10` | Signatures verified per message; the rest are ignored. Each costs a DNS lookup. Must be positive. |
| `VERIFY_QUARANTINE_AT` | `0.5` | Score from which rule 14 quarantines. Between 0 and 1, and not above `VERIFY_REJECT_AT`. |
| `VERIFY_REJECT_AT` | `0.9` | Score from which rule 13 rejects, when reject on policy is on. Between 0 and 1. |
| `VERIFY_REJECT_ON_POLICY` | `false` | Let rules 5, 10 and 13 reject. Off, they quarantine. |
| `VERIFY_TIMEOUT` | `10s` | Time allowed for the whole verification of one message. |
| `VERIFY_DNS_RESOLVER` | empty | DNS server to query, as `host:port`. Empty uses the system resolver. |
| `VERIFY_RSPAMD_URL` | empty | Base URL of your rspamd, such as `http://127.0.0.1:11334`. Empty turns rspamd off. |
| `VERIFY_RSPAMD_TIMEOUT` | `2s` | Time allowed for the rspamd call. Shorter than `VERIFY_TIMEOUT`. |

Blocklists answer differently to queries that come through a large public
resolver: many refuse them, with an address that means "query refused" and
not "listed". MailVault reads those answers as a blocklist that could not be
consulted, not as a listing, but you get no reputation data either. Use a
resolver of your own (`VERIFY_DNS_RESOLVER`) when you configure zones.

## 7. What it does not do, on purpose

- **No greylisting.** Asking a first-time sender to come back later delays a
  confirmation email by minutes, and waiting for exactly that kind of
  message is what an inbox here is often for. rspamd's `greylist` verdict is
  read as "suspicious" instead.
- **No content scoring of its own.** The server reads headers only to
  authenticate the message: the signatures, and `From:` for DMARC. Judging
  content is rspamd's job, if you run one.
- **No guesses about a domain.** No "domain age", no list of suspicious
  top-level domains. Reputation means the blocklists you chose.
- **No hidden quarantine.** See [the four outcomes](#2-the-four-outcomes).
- **No reason in the rejection.** See the same section.
