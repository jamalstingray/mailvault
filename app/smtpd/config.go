// Package smtpd hosts MailVault's inbound SMTP listener. It owns the protocol
// surface and the connection-level controls (rate limit, connection caps,
// TLS); all business logic lives in domain/forward.
package smtpd

import (
	"log/slog"
	"time"
)

// TLSMode selects how the listener handles transport security.
type TLSMode string

const (
	// TLSOff serves plaintext and does not advertise STARTTLS. Appropriate
	// only when something in front terminates TLS.
	TLSOff TLSMode = "off"
	// TLSStartTLS serves plaintext and advertises STARTTLS, the usual choice
	// for ports 25 and 587.
	TLSStartTLS TLSMode = "starttls"
	// TLSImplicit wraps the listener in TLS, so the connection is encrypted
	// from the first byte. This is port 465.
	TLSImplicit TLSMode = "implicit"
)

// Config holds the SMTP listener's runtime settings. app/daemon populates it
// from the environment; nothing here is read from the environment directly.
type Config struct {
	// Addr is the listen address, e.g. "0.0.0.0:25".
	Addr string
	// Hostname is the name this listener announces in the SMTP greeting
	// (assigned to smtp.Server.Domain). It has no bearing on TLS: server-side
	// certificate selection depends on Certificates/GetCertificate and the
	// client's SNI, not on any field in our outbound tls.Config.
	Hostname string

	TLSMode TLSMode
	TLSCert string
	TLSKey  string

	// RequireTLS refuses any MAIL FROM sent in the clear — over a plaintext
	// connection that has not (yet) completed STARTTLS, and trivially
	// satisfied by TLSImplicit, which is encrypted from the first byte —
	// replying 530 rather than accepting the transaction. The daemon
	// defaults this on for anything but local development.
	//
	// The refusal is deliberately loud: the sender gets an explicit SMTP
	// reply naming exactly what to do (issue STARTTLS) and can retry
	// immediately on the same connection. That is the opposite of a spam
	// false positive from the anti-spam pipeline, which is silent — the
	// message is accepted and then simply never arrives, with nothing for
	// the sender to act on and no signal for the operator either. A loud,
	// explainable refusal at the protocol level is the better failure mode.
	RequireTLS bool

	MaxMessageBytes int64
	// MaxHeaderBytes is the largest header a message may have, measured up
	// to the blank line that ends it; a larger one is refused with 552
	// before it is verified. Zero is no limit.
	//
	// It is its own limit because a header costs more to read than its
	// size. The DKIM verifier puts a folded field together one line at a
	// time, copying what it has so far for each, so a field of n short
	// lines costs n squared: a megabyte of them was measured at forty
	// seconds of one processor, and nothing interrupts it.
	MaxHeaderBytes int64
	// MaxHeaderFields is the most fields a header may have, a folded field
	// counting once; one with more is refused with 552 before it is
	// verified. Zero is no limit.
	//
	// It is the second half of MaxHeaderBytes. The DKIM verifier looks for
	// each field a signature names by going through every field of the
	// header, so a signature that names many, over a header of many, costs
	// their product: 3.4 seconds of one processor was measured within
	// 102400 bytes, and 1.4 with the fields held to 1000. It takes a
	// signature whose key is published, so a sender with a domain.
	MaxHeaderFields int
	MaxRecipients   int
	ReadTimeout     time.Duration
	WriteTimeout    time.Duration

	// Verifier runs the anti-spam pipeline (domain/verify) once per message,
	// at DATA, before any recipient is delivered to. Nil disables
	// verification entirely: every message is accepted and tagged
	// "accept".
	Verifier Verifier

	// RatePerMinute and RateBurst are the per-IP connection rate limit. A
	// RatePerMinute of zero or less disables limiting entirely.
	RatePerMinute int
	RateBurst     int

	// MaxConcurrentConnections caps how many SMTP connections may be open at
	// once, across all source IPs. Zero disables the cap. It exists because
	// RatePerMinute/RateBurst bound the rate at which new connections are
	// admitted, not how long an admitted one may stay open — a peer that never
	// sends a byte (or one permitted 60 sessions/minute that each live
	// indefinitely) would otherwise accumulate unbounded concurrent
	// connections, each holding a goroutine plus, during DATA, a
	// buffer of up to MaxMessageBytes. Its worst-case memory bound
	// is MaxConcurrentConnections * MaxMessageBytes, if that many connections
	// all reach DATA at once — that product is what to check against the
	// smallest host this is deployed on before changing either value.
	MaxConcurrentConnections int

	// MaxConnectionsPerIP caps how many connections a single source IP may
	// hold open at once, bucketed the same way as the rate limiter
	// (hostKey/bucketKey — IPv6 masked to its /64). Zero disables it.
	//
	// MaxConcurrentConnections alone is a single global budget: one IP that
	// fills it starves every other sender for as long as its connections stay
	// open, and it can do so faster than a rate limit alone would suggest,
	// since RatePerMinute bounds admission rate, not how many of those
	// admissions are still open at once. This is the per-source floor
	// beneath that global backstop.
	MaxConnectionsPerIP int

	// MaxConnectionLifetime is an absolute cap on how long an admitted
	// connection may stay open, applied once at accept. Zero or negative
	// disables it.
	//
	// ReadTimeout/WriteTimeout bound each individual read or write, and
	// go-smtp refreshes both on every one (conn.go:1262-1303 in v0.25.0) —
	// so a peer that sends or receives one byte just inside each window can
	// hold its connection, and the MaxConcurrentConnections/
	// MaxConnectionsPerIP slot it occupies, open indefinitely for the price
	// of a trickle of traffic. MaxConnectionLifetime is what actually bounds
	// the connection rather than each operation on it.
	MaxConnectionLifetime time.Duration

	// OpTimeout bounds each database operation performed during a session, so
	// a stalled database cannot pin an SMTP connection open indefinitely.
	OpTimeout time.Duration

	// DeliverTimeout bounds the single Deliver call made at DATA. It is
	// separate from OpTimeout because the two bound
	// fundamentally different work: OpTimeout covers one database lookup at
	// RCPT TO, while a Deliver call opens an entire outbound SMTP
	// transaction to the relay — dial, TLS handshake, AUTH, MAIL, one RCPT
	// per destination, and the whole message body. Sharing one budget would
	// force the operator to choose between letting a stalled database pin a
	// connection open for the length of a relay transaction, or aborting
	// every forward through a merely slow relay.
	//
	// Zero falls back to OpTimeout inside New, so a caller that never sets
	// this field keeps working exactly as it did before the field existed —
	// and, in particular, never gets an already-expired deadline.
	DeliverTimeout time.Duration

	// Debug logs the raw protocol dialogue at debug level. It prints message
	// content, so it must never be enabled in production.
	Debug bool

	// Logger receives a Warn record for every connection limitedListener
	// refuses at accept (rate limit, either concurrency cap, or an expired
	// lifetime). The refused peer gets no diagnostic of its own — writing one
	// would mean writing plaintext onto a socket that, in TLSImplicit mode,
	// the peer expects to open with a ClientHello — so this is the only
	// signal an operator has that mail is being refused at all.
	//
	// Optional: Listen falls back to slog.Default() when nil. New populates
	// this on its own stored copy of cfg from the logger it's given, so a
	// Server built via New and then listened to via Server.Listen never needs
	// to set this directly — it matters only when calling the package-level
	// Listen(cfg) without going through a Server, which is uncommon outside
	// tests.
	Logger *slog.Logger
}
