# Security policy

## Reporting a vulnerability

Do not open a public issue or pull request for a vulnerability: both are
visible to everyone from the moment they are created.

Report it privately through GitHub instead. On the repository's **Security**
tab choose **Report a vulnerability**, or go straight to
<https://github.com/mailvault/mailvault/security/advisories/new>. The report
is visible only to you and to the maintainers, and the fix is discussed and
prepared there before anything is published.

A report is easiest to act on when it says:

- which part is affected: the server (`mailvaultd`), the CLI (`mailvault`) or
  the Go client (`pkg/mailvault`), and the version or commit;
- what an attacker needs (an account, a verified domain, a position on the
  network) and what they gain;
- how to reproduce it, as the smallest configuration and steps you can find.

Once a fix is released the advisory is published, crediting you unless you
would rather it did not.

MailVault is maintained on a best-effort basis. No response time is promised.

## Supported versions

Only the latest release receives security fixes. A fix is released as a new
version; it is not backported to earlier ones.

`v0.1.0` is an earlier implementation that this one replaced. It is not
maintained and receives no fixes.

## Scope

In scope is the code in this repository. A vulnerability in a dependency
belongs with that dependency's maintainers, but tell us too if it can be
reached through MailVault.
