# A whole MailVault on one machine

Receiving mail normally takes a domain whose DNS you control. This directory
replaces that with three containers, so you can add a domain, verify it,
send it a message and watch the message arrive without touching public DNS:

| Container | Stands in for | Where |
| --------- | ------------- | ----- |
| `postgres` | the database | `127.0.0.1:5432` |
| `dns` | the internet's DNS: it knows the record that verifies `example.test` and says every other name does not exist | `127.0.0.1:5354` |
| `mailbox` | the mailbox you forward to ([Mailpit](https://mailpit.axllent.org)); it shows what it receives in a web page and sends nothing on | SMTP on `127.0.0.1:1025`, the page at <http://127.0.0.1:8025> |

You need Docker with Compose, Go, and `curl`. Run every command from the
repository root.

From the release archives instead of the source, unpack both into one
directory and run the commands there. Skip `make build`, which needs Go and
the source, and use `./mailvaultd` and `./mailvault` wherever a command says
`./build/mailvaultd` and `./build/mailvault`.

## 1. Start the containers and the server

```bash
docker compose -f examples/local/compose.yaml up -d
make build

SMTP_ADDRESS=127.0.0.1:2525 \
VERIFY_DNS_RESOLVER=127.0.0.1:5354 \
RELAY_ADDRESS=127.0.0.1:1025 RELAY_TLS_MODE=off \
./build/mailvaultd
```

`VERIFY_DNS_RESOLVER` points every DNS question the server asks at the `dns`
container, and `RELAY_ADDRESS` sends forwarded mail to the `mailbox`
container, in plaintext, which is all it speaks. Leave the server running
and use another terminal for the rest.

## 2. Add and verify a domain

```bash
./build/mailvault register --api-url http://localhost:3000 --email you@example.test
./build/mailvault domain add example.test
```

`domain add` prints the TXT record that proves the domain is yours. Hand its
value to the `dns` container, which is this setup's way of publishing it:

```bash
MAILVAULT_TXT='mailvault-verify=<the value printed>' \
  docker compose -f examples/local/compose.yaml up -d dns

./build/mailvault domain verify example.test
# status:  verified
```

## 3. Forward an address and send it a message

```bash
./build/mailvault addr add hi@example.test --to you@mailbox.test

curl smtp://127.0.0.1:2525/sender.test \
  --mail-from ada@sender.test --mail-rcpt hi@example.test \
  --upload-file examples/local/hello.eml
```

The message is now at <http://127.0.0.1:8025>, addressed to
`you@mailbox.test`. Its source shows what the server added on the way: a
`Received:` line and an `Authentication-Results` header. The server's log
has the verdict:

```
msg="verify: pipeline complete" action=accept score=0.3 spf=none dkim=none dmarc=none …
msg="message forwarded" …
```

`sender.test` publishes nothing, as far as this DNS knows, so SPF, DKIM and
DMARC all come back "none" and the message is accepted on its score.
[docs/verification.md](../../docs/verification.md) explains the numbers.

## 4. Things to try from here

- Send to an address you did not add, `nobody@example.test`: the server
  refuses it at `RCPT TO`, and `curl` says `RCPT failed: 550`.
- Stop the `mailbox` container
  (`docker compose -f examples/local/compose.yaml stop mailbox`) and send to
  `hi@example.test` again: the server answers
  `451 4.3.0 Temporary failure, try again later`, which a sending server
  would retry. `curl` shows that as "Weird server reply"; add `-v` to see
  the line itself.
- Keep mail in an inbox, which needs no relay at all:

  ```bash
  ./build/mailvault inbox add notes
  ./build/mailvault addr add @example.test --inbox notes
  # send to any address at example.test, then:
  ./build/mailvault inbox messages notes
  ./build/mailvault inbox read notes 1
  ```

  `@example.test` is a catch-all, so from here on no address at the domain
  is unknown. [docs/inbox.md](../../docs/inbox.md) is the guide.

Endpoints are not served in this setup: they need a `WEBHOOK_SIGNING_KEY`,
and the server's log says so when it starts.

## 5. Clean up

Stop the server with Ctrl-C, then:

```bash
docker compose -f examples/local/compose.yaml down -v
```

`-v` removes the database with the containers. The CLI keeps the API key it
was given in its config file; `./build/mailvault logout` forgets it.

## If a port is taken

Each published port has a variable, and the server's settings follow it:

| Variable | Default | Then also set, for the server |
| -------- | ------- | ----------------------------- |
| `POSTGRES_PORT` | `5432` | `DATABASE_URL=postgres://postgres:postgres@localhost:<port>/mailvault?sslmode=disable` |
| `DNS_PORT` | `5354` | `VERIFY_DNS_RESOLVER=127.0.0.1:<port>` |
| `MAILBOX_SMTP_PORT` | `1025` | `RELAY_ADDRESS=127.0.0.1:<port>` |
| `MAILBOX_WEB_PORT` | `8025` | nothing: only the address of the page changes |

Give the same variables to every `docker compose` command, including the one
in step 2, or Compose will move the containers back to the defaults.
