# Changelog

What changed for someone who runs or uses MailVault, newest first. The
format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and
versions are `vMAJOR.MINOR.PATCH`. The page of each release also lists every
commit in it.

## Unreleased

No version has been tagged yet. This is what the first one will contain.

### Added

- **Forwarding.** Aliases on your own domains that relay accepted mail to up
  to 10 mailboxes through a smart host, with the message body untouched.
- **HTTP endpoints.** Mail posted to your own server, signed with Ed25519
  and encrypted to an age key, after a verification handshake
  ([docs/webhooks.md](docs/webhooks.md)).
- **Encrypted inboxes.** Mail stored as ciphertext only the holder of the
  key can read, kept for a limited time, read from the CLI or the API
  ([docs/inbox.md](docs/inbox.md)).
- **Message verification.** SPF, DKIM, DMARC, DNS blocklists and optional
  rspamd decide whether a message is accepted, quarantined or rejected
  ([docs/verification.md](docs/verification.md)).
- **Domains.** Ownership proved by a DNS TXT record. A record that goes
  missing takes nothing away; a domain passes to another account only after
  a contest its holder did not answer ([docs/domains.md](docs/domains.md)).
- **Catch-alls**, delivering to endpoints and inboxes.
- **Roles.** One process, or an `api` process and an `smtp` process that
  holds no database credentials ([docs/running.md](docs/running.md)).
- **The `mailvault` CLI**, with stable exit codes and JSON output for
  scripts ([docs/cli.md](docs/cli.md)), and the Go client `pkg/mailvault`
  ([docs/api.md](docs/api.md)).
- **Accounts.** API keys as the only credential; the last key of an account
  is not revoked unless forced, and whoever runs the server can issue a key
  to an account that has none (`mailvaultd issue-key`).
- **Release archives** of `mailvaultd` and `mailvault` for Linux and macOS,
  on amd64 and arm64, and a container image built from the `Dockerfile`.
