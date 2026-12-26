# MailVault

MailVault is a self-hosted mail server. It runs an SMTP
listener in front of your own domain, passes every inbound message through an
anti-spam pipeline (SPF, DKIM, DMARC, DNSBL, and optionally rspamd), and
relays accepted mail on to the real mailboxes you configure — Gmail,
Fastmail, another server, wherever you actually read mail. It can also post
mail to your own [HTTP endpoint](docs/webhooks.md), or keep it in an
[encrypted inbox](docs/inbox.md). Domains, aliases, and API keys are managed
through a small bearer-key REST API. With forwarding and webhooks nothing is
retained. An inbox does retain mail: stored encrypted to a key only you hold,
for a limited time (7 days by default).

## Quick start

Required configuration:

- `DATABASE_URL` — PostgreSQL connection string for domains, addresses, and
  accounts. Required when `ROLE` serves the API (`all`, the default, or
  `api`); the `smtp` role opens no database pool and does not need it.
- `SMTP_HOSTNAME` — the hostname this server identifies as in `EHLO` and
  `Received:` headers, and the default HELO name presented to the relay.
- `RELAY_ADDRESS` — the upstream smart host (`host:port`) that accepted mail
  is forwarded through. Required outside `ENVIRONMENT=development` when
  `ROLE` serves SMTP (`all` or `smtp`); the `api` role forwards nothing and
  does not need it.

See the Roles section below for what `ROLE=api` and `ROLE=smtp` each need
instead of the single-process defaults above.

Optional but commonly set:

- `RELAY_USERNAME` / `RELAY_PASSWORD` — credentials for `AUTH` against the
  relay. An empty username disables `AUTH` entirely.
- `REGISTRATION_TOKEN` — required in `X-Registration-Token` on
  `POST /v1/register`. Leave unset only for a single-operator deployment;
  otherwise anyone who can reach the API can register an account.

See `.env.example` for the full list of settings and their defaults.

```bash
make build && ./build/mailvaultd
```

With the default `ROLE=all`, this starts both the HTTP API (`HTTP_ADDRESS`,
default `0.0.0.0:3000`) and the SMTP listener (`SMTP_ADDRESS`, default
`0.0.0.0:25`) in one process — see the Roles section below for `ROLE=api` and
`ROLE=smtp`, which each start only one half.

For any role that serves the API (`all` or `api`), the database schema is
applied on start: `mailvaultd` runs its embedded migrations against
`DATABASE_URL` after checking the connection and before binding the listeners
it owns, so pointing it at an empty database is all the setup there is. A
migration failure stops startup rather than producing a daemon that reports
healthy and fails every query. Set `DATABASE_MIGRATE=false` if you run
migrations out of band instead. The `smtp` role opens no database pool and
never runs migrations.

## The `mailvault` CLI

`mailvault` is the command-line client for a running server. It manages
domains, forwarding addresses, inboxes and API keys over the same REST API the server
exposes — it never talks to the database.

```bash
make build          # builds build/mailvaultd and build/mailvault
```

### First run

Register an account on your server, or log in with a key you already have:

```bash
mailvault register --api-url https://mail.example.com --email you@example.com
# or
mailvault login --api-url https://mail.example.com
```

Either one stores the API URL and key in `$XDG_CONFIG_HOME/mailvault/config.json`
(`~/.config/mailvault/config.json` by default), created `0600`. Later commands
need no flags. If the file's permissions ever widen, the CLI refuses to read
it rather than use a key other local users can see.

A server with `REGISTRATION_TOKEN` set needs `--token` on `register`.

### Forwarding your first address

```bash
mailvault domain add example.com
```

That prints the TXT record to publish:

```
Publish this DNS TXT record:

  name:   _mailvault.example.com
  value:  mailvault-verify=<token>

Then run:  mailvault domain verify example.com
```

Once DNS has propagated:

```bash
mailvault domain verify example.com
mailvault addr add hi@example.com --to you@gmail.com
```

Mail to `hi@example.com` now forwards to your real mailbox. A catch-all is
written the way you would send to it, and delivers to endpoints and inboxes,
never to a mailbox, because it accepts every local part anyone invents (see
[docs/webhooks.md](docs/webhooks.md)):

```bash
mailvault addr add @example.com --endpoint prod
```

### Reading mail from an inbox

```bash
mailvault inbox add main                        # makes a key here, uploads the public half
mailvault addr add @example.com --inbox main
SINCE=$(mailvault inbox cursor main)
# ... mail is sent to any-name@example.com ...
mailvault inbox wait main --to any-name@example.com --since "$SINCE" --output json
```

Mail in an inbox is stored encrypted to a key only you hold; we cannot decrypt
what we store. It is kept for a limited time, 7 days by default. Back up the key
file: without it the mail cannot be read by anyone.
[docs/inbox.md](docs/inbox.md) is the guide.

### Everything else

```
mailvault whoami
mailvault keys list | new <name> | revoke <key-id>
mailvault domain add <domain> | list | show <domain> | verify <domain> | rm <domain>
mailvault addr add <address> --to <dest> | list [--domain <domain>] | show <address>
mailvault addr set <address> [--to <dest>] [--enable|--disable] | rm <address>
mailvault addr add <address> --inbox <name|id>
mailvault addr set <address> --inbox <name|id> | --no-inbox
mailvault inbox add <name> [--recipient age1...] | list | show <name|id> | rm <name|id> [--force]
mailvault inbox cursor <name|id>
mailvault inbox messages <name|id> [--to <address>] [--since <seq>] [--limit <n>]
mailvault inbox read <name|id> <seq> [--identity <file>]
mailvault inbox wait <name|id> [--to <address>] [--since <seq>] [--wait 2m] [--consume] [--identity <file>]
mailvault inbox drop <name|id> <seq>
```

Domains and addresses are named, not addressed by UUID: `example.com` and
`hi@example.com` work wherever an id does. API keys are the exception — they
are revoked by id, because key names are not unique.

### Scripting

`--output json` prints the API's own JSON to stdout and nothing else; every
message, prompt and error goes to stderr. The exception is `inbox read` and
`inbox wait`: the API returns ciphertext, so what they print is the decrypted
payload (the `json` format of [docs/webhooks.md](docs/webhooks.md) §2) with
`seq` and `inbox` added. Exit codes are stable:

| Code | Meaning |
|---|---|
| 0 | success |
| 1 | unexpected error |
| 2 | bad usage, or an unusable config file — nothing was sent |
| 3 | the API key was missing or refused |
| 4 | no such domain, address, key, inbox or message |
| 5 | it already exists, or it was changed by someone else while the command ran — nothing was written |
| 6 | the server rejected the input |
| 7 | network failure, server error, or DNS lookup unavailable — retryable |
| 8 | the domain's verification TXT record was not found |
| 9 | nothing arrived in the inbox before `--wait` passed |
| 10 | the endpoint did not complete its verification handshake |

Code 8 is separate from 6 so a script polling `domain verify` can tell "DNS
has not propagated yet" from "that domain name is wrong":

```bash
until mailvault domain verify example.com; do
  [ $? -eq 8 ] || exit 1   # anything but "record not found yet" is fatal
  sleep 60
done
```

Code 10 is separate from 8 for the same reason: `endpoint verify` failing
means your own HTTP endpoint was unreachable or did not echo the challenge,
which waiting for DNS will not fix. With `--output json` the two are
`verification_failed` and `endpoint_not_verified`.

Removing a domain or address asks for confirmation on a terminal and requires
`--force` without one, so a script has to state its intent.

### Settings

| Flag | Environment | Default |
|---|---|---|
| `--api-url` | `MAILVAULT_API_URL` | from the config file |
| `--api-key` | `MAILVAULT_API_KEY` | from the config file |
| `--config` | `MAILVAULT_CONFIG` | `$XDG_CONFIG_HOME/mailvault/config.json` |
| `--output` | `MAILVAULT_OUTPUT` | `text` |
| `--timeout` | — | `30s` |
| `--insecure` | `MAILVAULT_INSECURE` | `false` |

A flag beats the environment, which beats the config file, so CI never needs
to write to disk.

`MAILVAULT_INBOX_IDENTITY` holds an inbox's secret key itself
(`AGE-SECRET-KEY-1…`), for `inbox read` and `inbox wait` where there is no key
file. `--identity <file>` beats it, and it beats the key file in
`inboxes/<name>.key` beside the config file.

Plain `http` to anything but localhost is refused: the API key is a bearer
credential, and sending one in the clear is how it leaks. `--insecure` lifts
that when the connection is already protected by something else, such as a
tunnel. `MAILVAULT_INSECURE` is read as a boolean rather than tested for
presence, so `MAILVAULT_INSECURE=false` leaves the refusal in place, and an
explicit `--insecure=false` overrides the environment.

## Roles

`ROLE` selects which halves of the daemon one process runs
(`app/daemon/config.go`). It defaults to `all`, the single-process behaviour
that predates this split, so an existing deployment that sets nothing keeps
both halves.

| Role   | HTTP listener | SMTP listener | Database pool | Migrations | Recipient resolver |
| ------ | ------------- | -------------- | -------------- | ----------- | ------------------- |
| `all`  | `/healthz` + public API + internal routes when `INTERNAL_TOKEN` is set | yes | yes | per `DATABASE_MIGRATE` | `pg.ForwardRepository`, in-process |
| `api`  | `/healthz` + public API + internal routes | **no** | yes | per `DATABASE_MIGRATE` | none needed |
| `smtp` | `/healthz` only | yes | **no** | never | `resolverapi.Client` over HTTP |

The split exists so the internet-facing SMTP daemon can hold no database
credentials at all: an `api`-role process owns `DATABASE_URL` and runs the
migrations, while an `smtp`-role process resolves each recipient with a
bearer-authenticated HTTP call (`INTERNAL_TOKEN`) to the `api` role's
`/internal/v1/resolve` endpoint instead of querying Postgres directly.

An `smtp`-role process also encrypts inbox mail itself and stores the
ciphertext through `POST /internal/v1/inbox-messages` on the `api` role, under
the same token. See [docs/inbox.md](docs/inbox.md) §7 and §8 for that route,
what the token allows, and what to do before rolling the `api` role back.

## Deployment

The `all`-role single binary described above is the whole story for a local
or single-process deployment. The `Dockerfile` builds one image that serves
every role:

```bash
docker build --build-arg COMMIT=$(git rev-parse --short HEAD) \
  --build-arg BUILD_TIME=$(date -u +%Y-%m-%dT%H:%M:%SZ) -t mailvault .
```

To run the split, start that image twice:

- `ROLE=api`, with `DATABASE_URL` and `INTERNAL_TOKEN`.
- `ROLE=smtp`, with `API_URL` pointing at the api process, the same
  `INTERNAL_TOKEN`, `SMTP_HOSTNAME`, the TLS and `RELAY_*` settings, and no
  database URL.

The image runs as uid 1000, which cannot bind port 25: set
`SMTP_ADDRESS=0.0.0.0:2525` and map the public port 25 to it. Whatever does
the mapping must preserve the sender's source IP, because SPF, the blocklists
and the connection limits all depend on it. If you use webhooks, both roles
need the same `WEBHOOK_SIGNING_KEY` and `WEBHOOK_SIGNING_KEY_ID`.

Publish the MX record last, once the certificate is valid and the SMTP role is
healthy.

## Walkthrough

Register an account and get an API key:

```bash
curl -X POST http://localhost:3000/v1/register \
  -H 'Content-Type: application/json' \
  -d '{"email": "you@example.com"}'
# => {"user": {...}, "api_key": "..."}
```

Save the `api_key` and use it as a bearer token for everything else:

```bash
API_KEY=...
```

Add a domain you control:

```bash
curl -X POST http://localhost:3000/v1/domains \
  -H "Authorization: Bearer $API_KEY" \
  -H 'Content-Type: application/json' \
  -d '{"domain": "example.com"}'
# => {"id": "...", "domain": "example.com", "status": "pending",
#     "dns": {"txt_name": "_mailvault.example.com",
#              "txt_value": "mailvault-verify=<token>"}, ...}
```

Publish the `dns.txt_name` / `dns.txt_value` pair from the response as a TXT
record at your DNS provider, then ask MailVault to check it:

```bash
curl -X POST http://localhost:3000/v1/domains/{id}/verify \
  -H "Authorization: Bearer $API_KEY"
# => {"status": "verified", ...} once the record is visible
```

Add an alias (or a catch-all, with `local_part: null` and `endpoint_ids` or
`inbox_id` instead of `destinations`):

```bash
curl -X POST http://localhost:3000/v1/addresses \
  -H "Authorization: Bearer $API_KEY" \
  -H 'Content-Type: application/json' \
  -d '{
        "domain_id": "...",
        "local_part": "hello",
        "destinations": ["you@gmail.com"]
      }'
```

Finally, point the domain's MX record at `SMTP_HOSTNAME`. Once mail arrives
for `hello@example.com`, MailVault forwards it to every address in
`destinations`.

## SMTP replies

| Code | Enhanced code(s) | When | Meaning to the sender |
| ---- | ----------------- | ---- | ---------------------- |
| 250  | — | `RCPT TO` accepted, or `DATA` delivered | The recipient exists (or resolves via catch-all) and the message was relayed, posted to its endpoints, stored in its inbox, or any combination of these. |
| 421  | 4.7.0 | Too many invalid `RCPT TO` in one connection (`maxFailedRecipients`, 20) | "Too many invalid recipients" — back off; this connection has hit its bad-recipient limit. |
| 451  | 4.3.0 | `RCPT TO`: the address has nowhere to deliver to, or resolution failed for an unrecognised reason; `DATA`: an inbox is full, reading the message failed for a reason with no more specific code (see 552 below for the one that has one), the verification pipeline temp-failed, timed out, or returned an unrecognised action, or delivery failed transiently | "Temporary failure, try again later" — nothing here is a permanent rejection. |
| 530  | 5.7.0 | `MAIL FROM` sent without negotiated TLS, when `SMTP_REQUIRE_TLS=true` (the default) | "Must issue a STARTTLS command first" — negotiate TLS, or connect on the implicit-TLS port, and retry; nothing about the sender or recipient was evaluated yet. |
| 550  | 5.1.1 · 5.1.2 · 5.7.1 · 5.1.3 · 5.7.1 | `RCPT TO`: no such recipient (5.1.1), domain not configured here (5.1.2), domain not verified (5.7.1), or invalid address (5.1.3); `DATA`: the anti-spam pipeline rejected the message outright (5.7.1, the one DATA-stage 550 — the rest are all RCPT-stage) | "No such recipient" / "Domain not configured here" / "Domain not verified" / "Invalid recipient address" / "Message rejected", respectively — this mailbox is not going to accept mail here, or this message specifically was refused; do not retry. |
| 552  | 5.3.4 | `DATA`: the message body exceeds `SMTP_MAX_MESSAGE_BYTES` — go-smtp's own `ErrDataTooLarge`, raised while reading the body, before this server's own code sees it | "Maximum message size exceeded" — permanent failure; shorten the message and retry, or ask the operator to raise the limit. |
| 554  | 5.5.1 · 5.4.4 | `DATA`: no valid recipients survived `RCPT` (5.5.1), or forwarding failed permanently — a relay 5xx, the loop guard tripped, or the message is over the inbox size limit (5.4.4) | "No valid recipients" / "Forwarding failed permanently", respectively — permanent failure; do not retry. |

The pipeline never reports which specific check failed (SPF, DKIM, a DMARC
policy, a blocklist) — every rejection uses the same fixed text, so a sender
can't use the reply to tune around the filter. The 530 TLS refusal is the
same shape: one fixed message, checked before anything else in the
transaction runs.

## TLS

`SMTP_REQUIRE_TLS` defaults to `true`: a `MAIL FROM` sent on a connection that
has not negotiated TLS — no STARTTLS completed, and not the implicit-TLS port
— is refused immediately, before anything else in the transaction runs. The
sender sees:

```
530 5.7.0 Must issue a STARTTLS command first
```

No recipient resolution is attempted, the failed-recipient counter is not
incremented, and nothing is logged beyond a fixed reason token. A client that
completes STARTTLS, or that connected on the implicit-TLS port
(`SMTP_TLS_MODE=implicit`), is accepted normally on that same connection.

Set `SMTP_REQUIRE_TLS=false` to accept plaintext mail again. The cost: both
the message body and the envelope (`MAIL FROM`/`RCPT TO`) travel unencrypted
to anyone who can observe the connection. Requiring TLS on a listener
configured to offer none (`SMTP_TLS_MODE=off`) is a startup error outside
`ENVIRONMENT=development` — you cannot require what you do not offer — and
only a warning inside it, since that pair is exactly the shipped default.

The certificate the SMTP listener presents hot-reloads: a rewritten
certificate and key (a Kubernetes Secret update from a cert-manager renewal,
most commonly) are picked up on the next TLS handshake, with no restart
needed. A broken or half-written pair is never served — the daemon logs the
reload failure and keeps serving the last good certificate until a complete
replacement appears.

Refusal alone protects only the message body: a downgraded sender is refused
before `DATA`, but `MAIL FROM` and `RCPT TO` are sent first, so the envelope
is still exposed to anyone who can intercept the connection. MTA-STS closes
that gap — a compliant sender fetches the policy over HTTPS first and
declines to connect at all rather than downgrade. Both MTA-STS and TLS-RPT
are published **per recipient domain**; for a domain `<d>` with MX host
`<mx>`:

```
_mta-sts.<d>        TXT   "v=STSv1; id=<YYYYMMDDn>"
https://mta-sts.<d>/.well-known/mta-sts.txt
                          version: STSv1
                          mode: testing
                          mx: <mx>
                          max_age: 604800
_smtp._tls.<d>      TXT   "v=TLSRPTv1; rua=mailto:tls-reports@<d>"
```

Start `mode` at `testing`, as shown, for the first week — publishing
`enforce` before TLS is fully validated makes a compliant sender silently
refuse delivery on any mismatch — then switch to `enforce` once that week
has passed with no unexpected TLS-RPT failure reports.

The `api` role serves the policy at `/.well-known/mta-sts.txt` when
`MTA_STS_MX` is set to your MX hostname (`MTA_STS_MODE` and `MTA_STS_MAX_AGE`
set the rest), so publishing it takes a `mta-sts.<d>` hostname with a valid
certificate routed to that role, plus the DNS records above. Change the `id`
whenever the policy changes, or senders keep the old one.

## What a forwarded message looks like

MailVault never rewrites the message body. It prepends a `Received:` trace
line (RFC 5321 §4.4) recording the HELO name, source IP, and this server's
`SMTP_HOSTNAME`, followed by an `Authentication-Results` header carrying the
SPF/DKIM/DMARC/DNSBL verdicts (any pre-existing header claiming this
deployment's identity is renamed out of the way first, so a forged one can't
be mistaken for the real one). A message the pipeline quarantines instead of
rejecting is still forwarded, tagged with `X-MailVault-Action: quarantine`
so the destination mailbox can filter on it — there is no server-side
quarantine folder to hide it in. The envelope sender (`MAIL FROM`) on the
outbound relay leg is rewritten to `FORWARD_BOUNCE_ADDRESS` (or
`bounces@`+`SMTP_HOSTNAME` if unset; never `mailer-daemon@`, which Postfix
rewrites to the null sender), not the original sender. This is
a known gap: without SRS, a bounce from a downstream MTA comes back to that
bounce address, which MailVault always refuses at `RCPT TO` — even if you
host that domain here with a catch-all — so the bounce disappears rather than
reaching the original sender. The one exception to the rewrite is a message
that arrived with a null reverse-path (`MAIL FROM:<>`, which is what a bounce
itself looks like): that stays null on the way out, as RFC 5321 §4.5.5
requires, so forwarding a bounce can never provoke another one.

Byte identity is exact for everything that arrives over SMTP, dot-stuffed
lines included. There is one caveat, and it is not reachable from the SMTP
listener: the outbound leg is written through Go's `net/textproto` dot
writer, which rewrites a bare `LF` to `CRLF` and terminates a final line that
has none. A message received over SMTP always ends in `CRLF` and carries no
bare `LF` the sender did not already send as `CRLF`, so in practice the
relayed bytes match the received ones exactly — but a caller driving the
relay client directly should know the normalisation exists.

`PUT /v1/addresses/{id}` replaces the whole alias: `destinations` and
`enabled` are both required, and a body that omits either is rejected with
400. There is no partial update.

Because it replaces everything, a client that reads an address, changes one
field and sends the rest back as it read it would undo any edit made in
between. Every address and endpoint therefore carries a `version` that counts
its edits. Send the version you read in the body of `PUT /v1/addresses/{id}`
or `PATCH /v1/endpoints/{id}` and the edit is refused with `409 conflict`,
writing nothing, if it is no longer current: read again and retry. `version`
is optional; without it the request replaces whatever is stored. The CLI
always sends it, and exits 5 on that conflict.

`GET /v1/addresses` answers with a JSON array, oldest address first. An
account can hold more addresses than one response carries, so the list is
read a page at a time:

```bash
curl -i "http://localhost:3000/v1/addresses?limit=500" \
  -H "Authorization: Bearer $API_KEY"
# => HTTP/1.1 200 OK
#    Next-Cursor: MTc4ODc3...
#    [ {"id": "...", "local_part": "hello", ...}, ... ]

curl -i "http://localhost:3000/v1/addresses?limit=500&cursor=MTc4ODc3..." \
  -H "Authorization: Bearer $API_KEY"
```

A page holds at most `limit` addresses, 1000 at the most, and ends sooner
when the addresses on it are large: a response stays under 512 KiB. Whether
there is another page is said by the `Next-Cursor` response header and by
nothing else. Send its value back as `cursor`, unchanged and with the same
filters, until a response comes without it. Read that way, every address
that exists throughout is returned exactly once, whatever is added or
deleted in the meantime.

Three filters narrow the list, alone or together: `domain=<id>`,
`local_part=<name>` and `catch_all=true|false`. A domain and a local part
name one alias, and a domain and `catch_all=true` its catch-all, so finding
an address is one request for one address:

```bash
curl "http://localhost:3000/v1/addresses?domain=$DOMAIN_ID&local_part=hello&limit=1" \
  -H "Authorization: Bearer $API_KEY"
# => [ {"id": "...", "local_part": "hello", ...} ]   or   []
```

A request with neither `limit` nor `cursor` is the one clients made before
pages existed, and it still means the whole list in one response. Once the
list no longer fits in one, it is refused with `400 validation` instead of
being cut to a first page that such a client would take for all of it. The
CLI and `pkg/mailvault` always page: `ListAddresses` reads every page,
`ListAddressesPage` one, and `FindAddress` looks one address up by name.

## Roadmap

An MCP server for reading inboxes is next. SRS, DKIM signing of forwarded
mail, direct-to-MX delivery, and scoped API keys are deferred.

## License

MIT
