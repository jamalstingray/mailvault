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

There are two ways to run MailVault, and they ask for different things.
Started with nothing set, the daemon is in `ENVIRONMENT=development`: it
starts without a relay, a certificate or a signing key, and says in its log
what does not work as a result. `ENVIRONMENT=production` refuses to start
until each of those is configured. Try it locally first.

### Run it locally

You need Go 1.27.5 or later (the version in `go.mod`) and a PostgreSQL
database. The tests run against PostgreSQL 16, and Docker is the short way to
get one:

```bash
docker run -d --name mailvault-postgres \
  -e POSTGRES_PASSWORD=postgres -e POSTGRES_DB=mailvault \
  -p 127.0.0.1:5432:5432 postgres:16
```

That is the database the default `DATABASE_URL` points at
(`postgres://postgres:postgres@localhost:5432/mailvault?sslmode=disable`). If
port 5432 is taken, publish another and set `DATABASE_URL` to match. The
schema needs no setup: the daemon applies its migrations when it starts.

Build both binaries and start the server:

```bash
make build          # build/mailvaultd, the server, and build/mailvault, the CLI
SMTP_ADDRESS=127.0.0.1:2525 ./build/mailvaultd
```

`SMTP_ADDRESS` is set because the default, `0.0.0.0:25`, is a port an
ordinary user cannot bind. The HTTP API listens on `HTTP_ADDRESS`, default
`0.0.0.0:3000`. From another terminal:

```bash
curl http://localhost:3000/healthz
# => {"status":"ok"}

./build/mailvault register --api-url http://localhost:3000 --email you@example.com
./build/mailvault domain add example.com
```

`register` prints an API key once and stores it, with the URL, for the
commands that follow. The rest of the CLI is described
[below](#the-mailvault-cli).

What a development server does not do, each with a warning in its log:

- **Forward mail.** With no `RELAY_ADDRESS` there is nowhere to send it, so
  a message that would be forwarded to a mailbox is deferred with a 451.
- **Encrypt SMTP.** `SMTP_TLS_MODE` is `off`, so mail is accepted in
  plaintext.
- **Deliver to HTTP endpoints.** With no `WEBHOOK_SIGNING_KEY`,
  `/v1/endpoints` is not served at all.
- **Restrict registration.** With no `REGISTRATION_TOKEN`, anyone who can
  reach the API can register an account.

Receiving real mail also needs a domain whose DNS you control: a domain is
verified by a TXT record, and mail reaches the server through its MX record.
To see mail flow without one, [examples/local](examples/local/README.md)
runs a database, a DNS server and a mailbox beside the server, on this
machine only: you add a made-up domain, verify it, send it a message and
watch the message arrive.

### Run it in production

Set `ENVIRONMENT=production`. The daemon then starts only when all of this
is configured, and names the missing setting when it is not:

| Setting | What it is |
|---|---|
| `DATABASE_URL` | The PostgreSQL database. Needed by the roles that serve the API. |
| `SMTP_HOSTNAME` | The name the server gives in `EHLO` and in `Received:` headers: the host your MX records point at. |
| `RELAY_ADDRESS` | The smart host (`host:port`) accepted mail is forwarded through, with `RELAY_USERNAME` and `RELAY_PASSWORD` if it asks for `AUTH`. `RELAY_TLS_MODE` defaults to `starttls`. |
| `SMTP_TLS_MODE`, `SMTP_TLS_CERT`, `SMTP_TLS_KEY` | `starttls` or `implicit`, and the paths of a certificate and key for `SMTP_HOSTNAME`. `SMTP_REQUIRE_TLS` defaults to `true`, and requiring TLS while offering none is refused at startup: see [TLS](#tls). |
| `WEBHOOK_SIGNING_KEY`, `WEBHOOK_SIGNING_KEY_ID` | The Ed25519 seed that signs what is posted to your HTTP endpoints, and the name receivers know that key by (default `1`). Required wherever mail is accepted, whether or not you use endpoints. Generate one with `head -c 32 /dev/urandom \| base64` and keep it: receivers verify against its public half. |
| `REGISTRATION_TOKEN` | Not required, and you want it: without it registration is open to anyone who can reach the API. Clients send it as `X-Registration-Token`, or `mailvault register --token`. |

`.env.example` lists every setting with its default. Splitting the server
into an API process and an SMTP process needs `INTERNAL_TOKEN` and `API_URL`
as well: see [Roles](#roles).

Port 25 needs privilege wherever it is bound. Run the binary with
`CAP_NET_BIND_SERVICE`, or listen higher (`SMTP_ADDRESS=0.0.0.0:2525`) and
forward the public port 25 to it. Whatever forwards must preserve the
sender's source IP: SPF, the blocklists and the connection limits all depend
on it.

#### With Docker

The `Dockerfile` builds one image that serves every role:

```bash
docker build --build-arg COMMIT=$(git rev-parse --short HEAD) \
  --build-arg BUILD_TIME=$(date -u +%Y-%m-%dT%H:%M:%SZ) -t mailvault .
```

The image serves HTTP on port 8888, not the binary's 3000: it sets
`HTTP_ADDRESS=0.0.0.0:8888`, the one port it exposes. It runs as uid 1000,
so give it an SMTP port it can bind and publish 25 onto that:

```bash
docker run -d --name mailvault \
  -p 8888:8888 -p 25:2525 \
  -v /srv/mailvault/tls:/tls:ro \
  --env-file mailvault.env mailvault

curl http://localhost:8888/healthz
# => {"status":"ok"}
```

`/srv/mailvault/tls` stands for a directory holding the certificate chain
and key for `SMTP_HOSTNAME`, as real files uid 1000 can read: a directory of
symlinks, such as certbot's `live/`, does not survive being mounted alone.
The `mailvault.env` is along these lines:

```
ENVIRONMENT=production
DATABASE_URL=postgres://mailvault:<password>@db.internal:5432/mailvault?sslmode=require
SMTP_HOSTNAME=mx.example.com
SMTP_ADDRESS=0.0.0.0:2525
SMTP_TLS_MODE=starttls
SMTP_TLS_CERT=/tls/fullchain.pem
SMTP_TLS_KEY=/tls/privkey.pem
RELAY_ADDRESS=smtp.relay.example:587
RELAY_USERNAME=<relay user>
RELAY_PASSWORD=<relay password>
WEBHOOK_SIGNING_KEY=<output of: head -c 32 /dev/urandom | base64>
WEBHOOK_SIGNING_KEY_ID=1
REGISTRATION_TOKEN=<a long random string>
```

The API key is a bearer credential, so put TLS in front of port 8888 before
it leaves the host: the CLI refuses plain `http` to anything but localhost.

### What starts

With the default `ROLE=all`, one process serves both the HTTP API and the
SMTP listener — see [Roles](#roles) for `ROLE=api` and `ROLE=smtp`, which
each start only one half.

For any role that serves the API (`all` or `api`), the database schema is
applied on start: `mailvaultd` runs its embedded migrations against
`DATABASE_URL` after checking the connection and before binding the listeners
it owns, so pointing it at an empty database is all the setup there is. A
migration failure stops startup rather than producing a daemon that reports
healthy and fails every query. Set `DATABASE_MIGRATE=false` if you run
migrations out of band instead. The `smtp` role opens no database pool and
never runs migrations.

### Recovering an account

An account's API keys are the only way in to it, and each is shown once, when
it is made. Someone who never received the answer to `register`, or who lost
or revoked every key, cannot get back in through the API: there is no
password, and the email cannot be registered a second time. Whoever operates
the server can issue that account a new key:

```bash
mailvaultd issue-key you@example.com              # the key is named "recovery"
mailvaultd issue-key you@example.com "new laptop" # or as you name it
```

Run it with the server's own configuration in the environment, where `ROLE`
is `all` or `api`: it reads `DATABASE_URL` and nothing else. In a container
that is `docker exec <container> mailvaultd issue-key you@example.com`. The
key is printed on stdout and nothing else is, so it can be piped to where it
is going; what is said about it goes to stderr. It shows up in `mailvault keys
list` like any other key, and nothing the account already had is revoked: a
key that leaked still has to be revoked by its holder.

The command does not check who is asking. Confirming that the request comes
from the account's holder is yours to do before you run it.

## The `mailvault` CLI

`mailvault` is the command-line client for a running server. It manages
domains, forwarding addresses, inboxes and API keys over the same REST API the server
exposes — it never talks to the database.

```bash
make build          # builds build/mailvaultd and build/mailvault
```

The examples below call it `mailvault`: put `build/mailvault` on your `PATH`,
or write `./build/mailvault`.

`mailvault version` says which build it is, and `mailvaultd --version` does
the same for the server.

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
domain:  example.com
id:      <id>
status:  pending

Publish this DNS TXT record to prove the domain is yours:

  name:   _mailvault.example.com
  value:  mailvault-verify=<token>

Then run:  mailvault domain verify example.com
```

Once DNS has propagated:

```bash
mailvault domain verify example.com
mailvault addr add hi@example.com --to you@gmail.com
```

Leave the TXT record in your zone after the domain is verified. Removing it
breaks nothing by itself, but it is what answers another account that claims
your domain: see [docs/domains.md](docs/domains.md).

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
mailvault keys list | new <name> | revoke <key-id> [--force]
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

`keys list` shows when each key was last used, to the minute: a key in
constant use is recorded once a minute, not once a request, so the time shown
can be up to a minute behind.

An account has no password, so its keys are the only way in. Revoking the
last one would leave nobody able to sign in to it, and the server refuses:
`DELETE /v1/keys/{id}` answers `409 last_key` and revokes nothing. `keys
revoke` then asks before going ahead, or takes `--force` where there is no
terminal to ask on; over HTTP the same choice is `?force=true`. That is there
for a leaked key that happens to be the only one. To replace a key, create the
new one with `keys new`, `login` with it, and revoke the old one last. An
account left with no key is [recovered by whoever runs the
server](#recovering-an-account).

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
| 11 | the domain's TXT record was found, but another account holds the domain and its record is missing: keep yours published and verify again after the time in the message |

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

Code 11 (`domain_contested`) is a wait of days, not minutes, and the loop
above stops on it. [docs/domains.md](docs/domains.md) explains what is being
waited for.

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

## Go client

`pkg/mailvault` is the Go client for this API, and what the CLI is built on.
It depends on nothing else in this repository.

```bash
go get github.com/mailvault/mailvault/pkg/mailvault
```

```go
// Command forward claims a domain and forwards one address on it.
package main

import (
	"context"
	"errors"
	"fmt"
	"log"
	"os"

	"github.com/mailvault/mailvault/pkg/mailvault"
)

func main() {
	client, err := mailvault.New("https://mail.example.com",
		mailvault.WithAPIKey(os.Getenv("MAILVAULT_API_KEY")))
	if err != nil {
		log.Fatal(err)
	}
	ctx := context.Background()

	domain, err := client.AddDomain(ctx, "example.com")
	var apiErr *mailvault.Error
	if errors.As(err, &apiErr) {
		// Code is the API's stable error code: branch on it, not on the message.
		log.Fatalf("the server refused: %s (%d): %s", apiErr.Code, apiErr.StatusCode, apiErr.Message)
	}
	if err != nil {
		log.Fatal(err) // the request never got an answer
	}
	fmt.Println("publish this TXT record:", domain.DNS.TXTName, domain.DNS.TXTValue)

	alias := "hello"
	address, err := client.AddAddress(ctx, domain.ID, &alias, []string{"you@example.org"}, nil, "")
	if err != nil {
		log.Fatal(err)
	}
	fmt.Printf("%s@%s forwards to %v\n", *address.LocalPart, address.Domain, address.Destinations)
}
```

Give `New` an `https` URL. It refuses plain `http` to any host but this
machine, because the API key goes out with every request;
`mailvault.WithInsecureHTTP()` lifts that for a connection something else
already protects. The package documentation has runnable examples and every
method.

| Client | Paths it calls | With this server |
|---|---|---|
| `github.com/mailvault/mailvault/pkg/mailvault` | `/v1/…` | Yes. Client and server are in one repository and tested together at every commit: use the client from the version of the server you run. |
| `github.com/mailvault/mailvault-go-sdk` v0.1.0 | `/api/v1/…` | No. It was written for an earlier API, and this server serves none of those paths. |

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

[Run it in production](#run-it-in-production) covers a single process and
the image. To run the split, start that image twice:

- `ROLE=api`, with `DATABASE_URL` and `INTERNAL_TOKEN`.
- `ROLE=smtp`, with `API_URL` pointing at the api process (its port 8888),
  the same `INTERNAL_TOKEN`, `SMTP_HOSTNAME`, `SMTP_ADDRESS=0.0.0.0:2525`,
  the TLS and `RELAY_*` settings, and no database URL.

If you use webhooks, both roles need the same `WEBHOOK_SIGNING_KEY` and
`WEBHOOK_SIGNING_KEY_ID`. A role checks at startup only the settings it
reads, so the two can also simply be given the same environment.

Publish the MX record last, once the certificate is valid and the SMTP role is
healthy.

## Walkthrough

The same steps as the CLI's, as the HTTP requests underneath. The examples
call a server [run locally](#run-it-locally), on port 3000; the image serves
the same API on 8888.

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

Keep the record published afterwards. A verified domain's object carries
`txt_missing_since` and `contested_until`, both `null` while the record is
where it should be; [docs/domains.md](docs/domains.md) says what they mean
and how a domain can pass to another account.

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

### Changing an address

An address delivers to any mix of three things: mailboxes (`destinations`,
up to 10), HTTP endpoints (`endpoint_ids`, up to 3, see
[docs/webhooks.md](docs/webhooks.md)) and one inbox (`inbox_id`, see
[docs/inbox.md](docs/inbox.md)). It needs at least one of them. A catch-all
takes endpoints and an inbox only.

`PUT /v1/addresses/{id}` replaces the whole alias: `destinations` and
`enabled` are both required, and a body that omits either is rejected with
400. There is no partial update, so send everything the address should keep:

```bash
curl -X PUT http://localhost:3000/v1/addresses/{id} \
  -H "Authorization: Bearer $API_KEY" \
  -H 'Content-Type: application/json' \
  -d '{
        "destinations": ["you@gmail.com", "backup@example.net"],
        "endpoint_ids": [],
        "inbox_id": null,
        "enabled": true,
        "version": 1
      }'
```

`"enabled": false` switches the address off without deleting it: mail for it
is refused as if it did not exist, and its settings are kept for when it is
switched back on. To deliver somewhere other than a mailbox, send
`"destinations": []` with the `endpoint_ids` or `inbox_id` that replace it.

Because it replaces everything, a client that reads an address, changes one
field and sends the rest back as it read it would undo any edit made in
between. Every address and endpoint therefore carries a `version` that counts
its edits. Send the version you read in the body of `PUT /v1/addresses/{id}`
or `PATCH /v1/endpoints/{id}` and the edit is refused with `409 conflict`,
writing nothing, if it is no longer current: read again and retry. `version`
is optional; without it the request replaces whatever is stored. The CLI
always sends it, and exits 5 on that conflict.

### Listing and finding addresses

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


## SMTP replies

| Code | Enhanced code(s) | When | Meaning to the sender |
| ---- | ----------------- | ---- | ---------------------- |
| 250  | — | `RCPT TO` accepted, or `DATA` delivered | The recipient exists (or resolves via catch-all) and the message was relayed, posted to its endpoints, stored in its inbox, or any combination of these. |
| 421  | 4.7.0 | Too many invalid `RCPT TO` in one connection (`maxFailedRecipients`, 20) | "Too many invalid recipients" — back off; this connection has hit its bad-recipient limit. |
| 451  | 4.3.0 | `RCPT TO`: the address has nowhere to deliver to, or resolution failed for an unrecognised reason; `DATA`: an inbox is full, reading the message failed for a reason with no more specific code (see 552 below for the one that has one), the verification pipeline temp-failed, timed out, or returned an unrecognised action, or delivery failed transiently | "Temporary failure, try again later" — nothing here is a permanent rejection. |
| 451  | 4.7.1 | `RCPT TO`: the recipient's domain is contested — another account has proved its TXT record and the holder's is missing ([docs/domains.md](docs/domains.md)) | "Domain ownership is being confirmed, try again later" — keep the message and retry; the domain's mail is delivered to nobody until the contest is settled. |
| 452  | 4.5.3 | `RCPT TO`: the transaction already has `SMTP_MAX_RECIPIENTS` recipients (50 by default) | "Maximum limit of N recipients reached" — send the remaining recipients in another transaction. The limit is advertised as `LIMITS RCPTMAX` (RFC 9422). See [docs/delivery.md](docs/delivery.md). |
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
SPF, DKIM and DMARC verdicts (any pre-existing header claiming this
deployment's identity is renamed out of the way first, so a forged one can't
be mistaken for the real one). A message the pipeline quarantines instead of
rejecting is still forwarded, tagged with `X-MailVault-Action: quarantine`
so the destination mailbox can filter on it — there is no server-side
quarantine folder to hide it in. How a message comes to be accepted,
quarantined or rejected, and the `VERIFY_*` settings that change it, are in
[docs/verification.md](docs/verification.md). The envelope sender (`MAIL FROM`) on the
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

## Documentation

| Guide | For |
| ----- | --- |
| [docs/webhooks.md](docs/webhooks.md) | Receiving mail at your own HTTP endpoint: the payload, its signature, decrypting it, and what your reply means. |
| [docs/inbox.md](docs/inbox.md) | Keeping mail in an encrypted inbox and reading it from the CLI or the API. |
| [docs/domains.md](docs/domains.md) | Who holds a domain: why the TXT record stays published, what happens when it goes missing, and how a domain passes to another account. |
| [docs/verification.md](docs/verification.md) | Running the server: how a message is accepted, quarantined or rejected, and the `VERIFY_*` settings. |
| [docs/delivery.md](docs/delivery.md) | One message for several recipients: what each one gets when a delivery fails, where duplicates come from, and what `SMTP_MAX_RECIPIENTS=1` costs. |
| [examples/local](examples/local/README.md) | Trying all of it on one machine, with no public DNS. |
| [CONTRIBUTING.md](CONTRIBUTING.md) | Building, testing and sending a change. |

## Roadmap

An MCP server for reading inboxes is next. SRS, DKIM signing of forwarded
mail, direct-to-MX delivery, and scoped API keys are deferred.

## Contributing

[CONTRIBUTING.md](CONTRIBUTING.md) has the build, the checks CI runs and how
to send a change. To report a vulnerability, follow
[SECURITY.md](SECURITY.md): privately, never in a public issue.

## License

MIT
