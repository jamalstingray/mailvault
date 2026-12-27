# Running a MailVault server

The [README](../README.md#quick-start) starts a server on your own machine,
in development mode, to try it. This page is for the one that receives real
mail: what it has to be given before it starts, how to run it from the image,
how to split it into two processes, and how its TLS behaves.

The settings that decide what happens to a message once it is accepted are
in [verification.md](verification.md), and those of inboxes in
[inbox.md](inbox.md) §8. Every setting, with its default, is in
[`.env.example`](../.env.example).

## What production requires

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

[`.env.example`](../.env.example) lists every setting with its default. Splitting the server
into an API process and an SMTP process needs `INTERNAL_TOKEN` and `API_URL`
as well: see [Roles](#roles).

Port 25 needs privilege wherever it is bound. Run the binary with
`CAP_NET_BIND_SERVICE`, or listen higher (`SMTP_ADDRESS=0.0.0.0:2525`) and
forward the public port 25 to it. Whatever forwards must preserve the
sender's source IP: SPF, the blocklists and the connection limits all depend
on it.

## With Docker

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

## What starts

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

## Roles

`ROLE` selects which halves of the daemon one process runs
([`app/daemon/config.go`](../app/daemon/config.go)). It defaults to `all`, the single-process behaviour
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
the same token. See [inbox.md](inbox.md) §7 and §8 for that route,
what the token allows, and what to do before rolling the `api` role back.

## Running the two roles apart

[With Docker](#with-docker) covers a single process and the image. To run
the split, start that image twice:

- `ROLE=api`, with `DATABASE_URL` and `INTERNAL_TOKEN`.
- `ROLE=smtp`, with `API_URL` pointing at the api process (its port 8888),
  the same `INTERNAL_TOKEN`, `SMTP_HOSTNAME`, `SMTP_ADDRESS=0.0.0.0:2525`,
  the TLS and `RELAY_*` settings, and no database URL.

If you use webhooks, both roles need the same `WEBHOOK_SIGNING_KEY` and
`WEBHOOK_SIGNING_KEY_ID`. A role checks at startup only the settings it
reads, so the two can also simply be given the same environment.

Publish the MX record last, once the certificate is valid and the SMTP role is
healthy.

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

## Recovering an account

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
key that leaked still has to be revoked by its holder. If the key cannot be
written to stdout the command fails and names the key it made, which nobody
has: run it again, and have the holder revoke the first.

The command does not check who is asking. Confirming that the request comes
from the account's holder is yours to do before you run it.
