# One message, several recipients

A sending server may hand over one message for several of your addresses at
once: a `To` and a `Cc` on the same domain, a list, a catch-all beside a
named address. This page says what each recipient gets when that happens,
what the sender is told, and what the one setting that changes it costs.

It matters because SMTP answers a message once. Each recipient is accepted
or refused on its own at `RCPT TO`, but after `DATA` there is a single reply
for the whole transaction, and MailVault delivers inside the transaction: it
keeps no queue of its own, so that reply is the only thing that decides
whether the sender tries again.

## What is decided for each recipient

At `RCPT TO`, before any of the message is sent:

| Reply | When | For that recipient |
|---|---|---|
| `250` | The address exists, or a catch-all covers it, and it has somewhere to deliver to. | It is part of the transaction. |
| `550` | No such address, a domain this server does not serve or that is not verified, or an address that cannot be read. | Refused for good. The others are unaffected. |
| `451` | The address exists but has nowhere to deliver to right now (none of its endpoints is verified, and it has no destination and no inbox), or the server could not look it up. | The sender retries this recipient alone. The others are unaffected. |
| `451` (`4.7.1`) | The domain is contested: another account has proved its TXT record and the holder's is missing ([domains.md](domains.md) §3). | Every recipient on that domain is deferred until the contest is settled. The others are unaffected. |
| `452` | The transaction already has `SMTP_MAX_RECIPIENTS` recipients (50 unless set). | The sender is expected to send it in another transaction. |

A recipient named twice is delivered to once, and so are two addresses that
fall to the same catch-all.

## What is decided for the message

After `DATA`, every recipient that was accepted shares one reply:

| Reply | Meaning | What a sending server does |
|---|---|---|
| `250` | Every sink of every recipient took the message. | Nothing more. |
| `451` | Something failed that may work later. | Sends the whole message again later, to every recipient of the transaction. |
| `554` | Something failed that will not work later. | Gives up and reports the failure to the author, for every recipient of the transaction. |
| `550` | [Verification](verification.md) rejected the message. | Gives up, as above. |

Verification runs once on the message, not once for each recipient, so its
verdict is always shared.

## The order a message is delivered in

1. **Inboxes and endpoints.** Every inbox and every endpoint of every
   recipient is tried, whatever happens to the others. An inbox or an
   endpoint that two recipients share gets a copy for each of them.
2. **The relay**, only if step 1 had no failure: one transaction to
   `RELAY_ADDRESS` for every forwarding destination. A destination that two
   recipients forward to is named once.

The relay comes last on purpose. A message that reaches an inbox or an
endpoint twice can be recognised as a repeat (see [Duplicates](#duplicates));
a message that reaches a mailbox twice cannot.

## When one recipient's delivery fails

The reply covers the transaction, so one recipient's failure becomes
everyone's. In each row the message was sent to two or three recipients at
once:

| What failed | Reply | Delivered by then | What follows |
|---|---|---|---|
| Nothing. | `250` | Everything. | |
| One recipient's endpoint or inbox, for now (the endpoint is down, the inbox is full). | `451` | The other inboxes and endpoints. Nothing was relayed. | The sender retries all of it. Forwarded recipients wait for the failing recipient's sink: until it recovers, or until the sender gives up, which is usually days later, and then the message is reported as failed for all of them. |
| One recipient's endpoint or inbox, for good (the endpoint answers `410 Gone`, the message is too large for the inbox). | `554` | The other inboxes and endpoints. Nothing was relayed. | No retry. The author is told the message failed for every recipient. For the forwarded ones that is true: their copy is never relayed. For the ones whose inbox or endpoint took it, it is not. |
| The relay, for now (it is unreachable, or defers every destination). | `451` | Every inbox and endpoint. | The sender retries all of it, and every inbox and endpoint is given the message again. |
| The relay refuses one destination for now and accepts another. | `451` | Every inbox and endpoint, and the destination that was accepted. | The retry sends the accepted destination a second copy. |
| The relay refuses one destination for good, whatever it says about the others. | `554` | Every inbox and endpoint, and each destination that was accepted. | No retry. The author is told the message failed for every recipient, including those it reached. A destination the relay only deferred never gets the message. |

A failure for good wins over a failure for now, because a retry could only
repeat the refusal while delivering again everything that had worked.

## Duplicates

A retry is the same message for the same recipients, so whatever arrived the
first time arrives again:

| Sink | A repeat is |
|---|---|
| An inbox | Dropped. The inbox keeps one copy of the same bytes for the same recipient. |
| An endpoint | Posted again, with the same `X-MailVault-Idempotency-Key`. Telling it apart is the receiver's job: see [webhooks](webhooks.md#6-duplicates). |
| A forwarding destination | Delivered again. Nothing here can mark it as a repeat; it carries the same `Message-ID`, which some mailbox providers use to hide the second copy. |

The key is a hash of the recipient and of the message exactly as it arrived.
A sender that rebuilds the message for each attempt, with a new `Date` or
`Message-ID`, defeats it.

## One recipient for each transaction

`SMTP_MAX_RECIPIENTS=1` gives every recipient a reply of its own. The server
advertises the limit (`LIMITS RCPTMAX=1`, RFC 9422) and answers `452` to a
second `RCPT TO`, which tells the sender to deliver the rest separately.
Then one recipient's dead endpoint no longer delays or bounces mail for
another, and no sink is sent a repeat because of someone else's failure.

What it costs:

- **Work.** A message for *n* recipients arrives *n* times: *n* times the
  bytes, *n* verifications with their DNS lookups, and *n* relay
  transactions where there was one.
- **Delay, depending on the sender.** How soon the second recipient gets the
  message is the sending server's decision, not this one's.

One message for three recipients, sent to a server with the limit at 1:

| Sender | What it did | All three delivered after |
|---|---|---|
| Exim 4.98.2 | Three transactions, one after another on the same connection. | under a second |
| Postfix 3.10.15 | Delivered the first recipient and put the other two back in its queue. Each later run of the queue delivered one more. | 19 minutes: the second after 9, the third after 19 |
| OpenSMTPD 7.7.0 | The same. | about 26 minutes: the second after 7, and the third was then scheduled for 19 minutes later |
| Python `smtplib` | Delivered the first recipient and returned the other two to the caller as refused. | never, unless the calling program sends them again |
| Go `net/smtp` `SendMail`, `curl` | Stopped at the `452`. | never: nothing was delivered, and the caller got an error |

With the default limit each of them delivered all three in one transaction,
in under a second. These are the defaults of the versions named, run on one
machine; the large mailbox providers were not tested, and a sender's retry
schedule is its own to configure.

So the limit of 1 trades one kind of delay for another. Without it, a
recipient waits only when another recipient of the same message has a
failing sink. With it, every message for several recipients is slower from
any sender that queues the rest, on every delivery, failing sink or not.
