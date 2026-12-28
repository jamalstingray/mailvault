# Domains: who holds one, and how that can change

A domain is yours on a MailVault server when you have published the TXT
record the server gave you and it has seen it. This page is about what
happens afterwards: what the record is for once the domain is verified, what
happens if it goes missing, and how a domain moves from one account to
another.

## 1. Claiming and verifying

Any account can add any domain name. Adding one proves nothing and reserves
nothing: it creates a *claim*, in status `pending`, with a TXT record of its
own to publish.

```
_mailvault.example.com   TXT   "mailvault-verify=<token>"
```

`mailvault domain verify example.com` (or `POST /v1/domains/{id}/verify`)
looks the record up. If it is there and no other account holds the domain,
the claim becomes `verified` and the server starts accepting mail for the
domain's addresses. Only one claim on a name is `verified` at a time; that
account is the domain's *holder*.

Several accounts can publish their records side by side: a TXT name holds any
number of values.

## 2. Keep the record published

The record is not only for the day you verify. It is what answers anyone else
who claims your domain, so leave it in your zone for as long as you use the
domain here.

The server looks at the record of each verified domain again from time to
time (once a day unless the operator set `DOMAIN_RECHECK_INTERVAL`), and
whenever you run `domain verify`.

**A missing record takes nothing away by itself.** The domain stays verified
and its mail is delivered. What changes is what you are shown:

- `mailvault domain show example.com` prints a warning and the record to
  publish again; `domain list` shows `verified (record missing)`;
- the API's domain object carries `txt_missing_since`, the time of the first
  look that did not find it (`null` while the record is there).

Publish the record again and the warning clears at the next look, or at once
if you run `domain verify`.

A DNS lookup that fails (a timeout, a resolver that is down) is not a missing
record. It changes nothing, in either direction.

## 3. A contest

A contest opens when both of these are true:

1. another account has claimed the same name **and its record is published**,
   so DNS says the domain is theirs to use;
2. the holder's record **is not** published.

It opens when the other account verifies and the server sees both. The
domain changes hands only if the holder's record is still missing when the
contest window ends: 72 hours, unless the operator set
`DOMAIN_CONTEST_WINDOW`.

**The window is the holder's time to answer, and that is all it is.** It
gives the holder three days to notice and put the record back, and a change
in DNS three days to reach every resolver. It is not a waiting period that
each claim has to serve: see [who the domain goes to](#who-the-domain-goes-to).

From the moment a contest opens until it is settled:

| | |
|---|---|
| The holder | Still holds the domain. `domain show` says another account has proved its record, and when the contest ends. The domain object carries `contested_until`. |
| The other account | Its `domain verify` answers `409 domain_contested` (CLI exit code 11) with the time from which verifying again will settle it. Its claim is `pending`: it holds nothing yet. |
| Mail for the domain | Delivered to **nobody**. Each recipient is answered `451 4.7.1`, which asks the sending server to keep the message and try again. Sending servers retry for days, so mail is delayed, not lost, as long as the window is shorter than that. |

Mail is held because during a contest the server does not know whose the
domain is. Delivering to the holder would hand the mail of a domain that may
have been sold to its previous owner; delivering to the other account would
hand it over before the holder has had time to answer.

### How it ends

- **The holder publishes its record again.** The contest is over at the next
  look, or at once on `domain verify`. The holder keeps the domain, mail
  flows, and the other account's `domain verify` is back to `409 conflict`.
  This works at any time before the domain has actually changed hands, even
  after the window.
- **The window passes and the holder's record is still missing.** The domain
  passes to another account: its claim becomes `verified` and the holder's
  becomes `superseded`. The server does this by itself, when its recheck
  job next looks at the domain after the window ends, normally within ten
  minutes ([§6](#when-the-job-runs-and-how-much-it-does) says what can make
  it longer); nobody has to ask again.
- **The window passes and nobody's record is published.** The contest closes
  and the holder keeps the domain. Verifying again later would open a new
  contest, with a full window.

Asking again during a contest does not move its end, in either direction.

### Who the domain goes to

When the window ends with the holder's record still missing, the domain goes
to **the claim whose record is published at that moment**. If several
accounts have theirs published, it goes to the one that claimed the name
first.

That need not be the account that opened the contest:

- An account that opened a contest and then took its record down gets
  nothing. Opening a contest earns no standing.
- An account that claims the name and publishes its record while a contest
  is already open joins that contest. It does not wait a window of its own,
  and it does not restart the one that is running.

This is deliberate. A record can only be published by whoever controls the
domain's DNS, and that is the one thing the server can know about who a
domain belongs to. The holder is protected by the window: it has had all of
it to say the domain is still theirs, whichever account ends up asking. An
account whose record is in the zone when the window ends is vouched for by
DNS as much as one whose record was there three days earlier.

The same rule is applied whether the contest is settled by the recheck job
or by an account running `domain verify` after the window. An account that
verifies then, with its record published, is given the domain unless an
earlier claim has its record published too; in that case the earlier claim
gets it and this one is answered `409 conflict`.

If both records are published, the holder always keeps the domain. To take
over a domain you bought, publish your record and make sure the previous
owner's is no longer in the zone, which it will not be if you replaced the
zone.

## 4. What changes hands, and what does not

Only the name. The new holder starts with a verified domain and **no
addresses**: nothing the previous holder built is given to them.

| Belongs to the previous holder | After the domain changes hands |
|---|---|
| Addresses on the domain | Kept on their account, on a claim now in status `superseded`. They receive nothing. |
| Inboxes and the mail in them | Kept. Still readable by that account and by nobody else. The new holder cannot list, read or learn of them. |
| Endpoints | Kept. They receive nothing from this domain. |
| Mail that arrives from now on | Goes to whatever addresses the **new** holder creates. A recipient the new holder has not created is answered `550 5.1.1`, even if the previous holder had it. |

The account that lost the domain sees it as `superseded` in `domain list` and
`domain show`, with an explanation. To get it back it does what anyone would:
publishes its record and runs `domain verify`. If the new holder's record is
in the zone, that is refused; if it is not, it opens a contest in turn.

A `superseded` claim can be removed with `domain rm` like any other, which
removes its addresses with it.

## 5. Statuses

| `status` | Meaning | Receives mail |
|---|---|---|
| `pending` | Claimed; not verified yet, or waiting for a contest it opened to end. | no |
| `verified` | This account holds the domain. | yes, unless `contested_until` is set |
| `failed` | The last `verify` did not find the record, or found the domain held by an account whose record stands. | no |
| `superseded` | This account held the domain and it passed to another after a contest. | no |

## 6. For the operator

| Setting | Default | |
|---|---|---|
| `DOMAIN_RECHECK_INTERVAL` | `24h` | How often a verified domain's record is looked up again. |
| `DOMAIN_CONTEST_WINDOW` | `72h` | How long a holder has to answer a contest. Keep it below the time sending servers retry (commonly four or five days), or mail deferred during a contest starts to bounce. |

Both must be positive. They are read by the roles that serve the API (`all`
and `api`), which also run the job that does the looking; the `smtp` role
ignores them. With several API replicas each runs the job: the lookups are
repeated, the outcome is not.

The lookups use `VERIFY_DNS_RESOLVER` when it is set.

### When the job runs, and how much it does

The job runs when the server starts and then every ten minutes, or more
often when either setting above is shorter than that. One run looks at up to
100 domains: up to 50 contests whose window has ended, and up to 50 domains
due their ordinary recheck. Neither kind can use the other's share. It asks
one DNS question at a time and gives each up to ten seconds.

So a contest is normally settled within ten minutes of its window ending.
That is how often the job looks, not a limit on how long settling takes:

- When more than 50 contests end together, the rest wait for the following
  runs, drawn at random.
- A domain whose DNS does not answer is left as it is and asked about again
  on a later run. Nothing is decided without an answer.
- A run in which many lookups are slow takes longer than ten minutes, and
  the next one starts when it ends.

Mail for a contested domain is deferred until its contest is settled, so
this is a delay worth watching. The job reports it in the log:

| Level | Message | When | Fields |
|---|---|---|---|
| `WARN` | `domain contests are past their window and not settled: mail for those domains is still deferred` | a run ended and left a contest open that was already past its window when the run began | `contests`, how many; `oldest_overdue_for`, how long ago the first of them ended |
| `WARN` | `domain recheck took longer than the time between runs` | a run outlasted the job's interval | `took`, `every` |
| `ERROR` | `domain recheck failed` | lookups or writes failed for some domains of a run | the error says how many of how many, and names the first by id |

One overdue contest on one run is usually a slow name server. A count that
grows from run to run means the job is not keeping up, or that DNS is not
answering from where the server runs.

The server also logs a contest opening and a domain changing hands at
`WARN`, by domain id. Domain names are not logged.

A contest can only be opened by someone who can publish a TXT record under
the domain, which is to say by someone who controls its DNS. A holder who
keeps their record published cannot be contested at all.

Existing deployments: after the upgrade the first runs of the job look at
every verified domain once (at most 50 per run). Domains whose record was
removed after verification will show `txt_missing_since` from then on, and
keep working.
