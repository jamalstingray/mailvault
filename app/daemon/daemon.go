package daemon

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/guilhermebr/gox/logger"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/mailvault/mailvault/app/api"
	"github.com/mailvault/mailvault/app/smtpd"
	"github.com/mailvault/mailvault/domain/account"
	"github.com/mailvault/mailvault/domain/endpoint"
	"github.com/mailvault/mailvault/domain/forward"
	"github.com/mailvault/mailvault/domain/inbox"
	"github.com/mailvault/mailvault/domain/routing"
	"github.com/mailvault/mailvault/domain/verify"
	"github.com/mailvault/mailvault/gateways/depositor"
	posterhttp "github.com/mailvault/mailvault/gateways/poster/http"
	relaysmtp "github.com/mailvault/mailvault/gateways/relay/smtp"
	"github.com/mailvault/mailvault/gateways/repository/pg"
	resolverapi "github.com/mailvault/mailvault/gateways/resolver/api"
	"github.com/mailvault/mailvault/internal/agecrypt"
	"github.com/mailvault/mailvault/internal/egress"
	"github.com/mailvault/mailvault/internal/websign"

	// Registers the "pgx" database/sql driver that migrate (below) opens its
	// dedicated migration connection through. pgxpool does not register it,
	// and without this the daemon's first startup migration fails with
	// "unknown driver" instead of applying the schema.
	_ "github.com/jackc/pgx/v5/stdlib"
)

// unconfiguredRelay refuses every send. It exists so a development daemon
// without RELAY_ADDRESS starts, binds, and 451s inbound mail visibly instead
// of failing at startup — Config.Validate already makes an empty
// RELAY_ADDRESS a startup error in every environment other than
// development, so this can never be what production runs on.
type unconfiguredRelay struct{}

func (unconfiguredRelay) Send(context.Context, string, []string, []byte) ([]forward.Outcome, error) {
	return nil, errors.New("relay not configured")
}

// inboxExpiryInterval is how often mail past INBOX_RETENTION is deleted, and
// so how long a message can outlive it.
const inboxExpiryInterval = 5 * time.Minute

// Build metadata injected at link time via ldflags.
var (
	BuildCommit = "undefined"
	BuildTime   = "undefined"
)

// dnsResolver builds the *net.Resolver the verification pipeline queries.
//
// *net.Resolver satisfies verify.Resolver with no adapter (pinned by a
// compile-time assertion in domain/verify/resolver.go), so this returns one
// directly rather than wrapping it. addr selects a specific DNS server;
// empty (the default, VERIFY_DNS_RESOLVER unset) leaves Dial nil, which
// makes *net.Resolver fall back to the system resolver exactly as it does
// everywhere else in this codebase.
func dnsResolver(addr string) *net.Resolver {
	if addr == "" {
		return &net.Resolver{}
	}
	return &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, network, addr)
		},
	}
}

// healthz is the operational endpoint every role serves, whatever else it
// does or does not mount. It is a plain function so newRouter and
// healthOnlyHandler answer it identically — a probe must not be able to tell
// the two roles apart.
func healthz(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(`{"status":"ok"}`))
}

// newRouter builds the daemon's HTTP handler for the roles that serve the
// API: the operational /healthz endpoint the daemon itself owns, plus the
// management REST API mounted at root. accounts and routes are concrete use
// case pointers, not interfaces: this is the one place they get wired
// together, and the api package declares the narrower interfaces its
// handlers actually need.
//
// resolver is the same forward.Repository the SMTP side resolves recipients
// through, handed to the API so a split deployment's smtp role can reach it
// over /internal/v1/*. healthRecorder is the same shape of collaborator for
// the companion /internal/v1/endpoint-health route: the smtp role reporting
// delivery outcomes back so `endpoint list` can show health without a
// database of its own. api.NewRouter mounts each of those routes only when
// both cfg.InternalToken and that route's own collaborator are present, so
// an all-role daemon with no token keeps exactly the surface it had before
// roles existed. Both must be a literal nil or a live value and never a
// typed nil pointer: that mount guard is an interface-nil check, and a typed
// nil would pass it and then panic on first use.
//
// endpoints is the endpoint use case, gated the same way: api.NewRouter
// mounts /v1/endpoints* only when it is non-nil, so a deployment with no
// webhook signing key configured gets no surface for creating an endpoint it
// could not then deliver to. It carries the same typed-nil caveat — pass a
// literal nil, never a nil *endpoint.UseCase.
//
// inboxes is the inbox use case, gated the same way and with the same
// typed-nil caveat: /v1/inboxes*, and the internal deposit route, are mounted
// only when it is non-nil.
//
// signingKeys is the public half of the webhook signing key, published
// unauthenticated at /.well-known/mailvault-webhook-keys. Empty serves an
// empty key list, which means no receiver can verify a signature, so it must
// be wired wherever endpoints are.
func newRouter(cfg Config, accounts *account.UseCase, routes *routing.UseCase, resolver forward.Repository, healthRecorder api.EndpointHealthRecorder, endpoints api.EndpointService, inboxes api.InboxService, signingKeys []api.SigningKey, log *slog.Logger) http.Handler {
	r := chi.NewRouter()
	r.Get("/healthz", healthz)
	// The MTA-STS policy, when this deployment publishes one. Config.Validate
	// has already rejected an invalid MTA_STS_MX by the time run reaches
	// here, so the error branch only guards a Config built in code that
	// skipped it — which gets no policy rather than a malformed one.
	if mxs, err := cfg.mtaSTSMXPatterns(); err != nil {
		log.Error("MTA_STS_MX is invalid, not publishing an MTA-STS policy", "error", err)
	} else if len(mxs) > 0 {
		r.Get(mtaSTSPath, mtaSTSHandler(mtaSTSPolicy(cfg.mtaSTSMode(), mxs, cfg.MTASTSMaxAge)))
	}
	r.Mount("/", api.NewRouter(api.Config{
		RegistrationToken: cfg.RegistrationToken,
		InternalToken:     cfg.InternalToken,
		// Derived from MTA_STS_MX rather than its own setting: see
		// Config.mxHost. Empty when none is declared, which omits the MX from
		// the DNS instructions instead of guessing one.
		MXHost: cfg.mxHost(),
		// The verifying half of WEBHOOK_SIGNING_KEY, or nothing when this
		// deployment configured none — in which case /v1/endpoints is
		// unmounted too (see the endpoints parameter), so there is no way to
		// create an endpoint whose signature nobody could verify.
		SigningKeys: signingKeys,
		// Sizes the internal deposit route's body limit, which must admit
		// every message the inbox use case would accept.
		InboxMaxMessageBytes: cfg.InboxMaxMessageBytes,
	}, accounts, routes, resolver, healthRecorder, endpoints, inboxes, log))
	return r
}

// healthOnlyHandler is the smtp role's entire HTTP surface. That role holds
// no database and no accounts, so there is nothing for the management API to
// serve; mounting it anyway would put an account surface — registration, key
// creation — on the one process deliberately exposed to the internet. Every
// other path 404s, which is also what tells an operator's probe apart from a
// misdirected API client: a 401 would mean the routes are there.
func healthOnlyHandler() http.Handler {
	r := chi.NewRouter()
	r.Get("/healthz", healthz)
	return r
}

// requireTLSWarning reports whether cfg leaves TLS enforcement inert, and
// the message build should warn with when it does. It is the development
// half of the rule Config.Validate enforces outside development: requiring
// TLS on a listener that offers none cannot be honoured, and since that is
// the shipped default pair, a development daemon has to start anyway — but
// not silently, or an operator would believe plaintext is being refused when
// it is not. Pure and side-effect free, like registrationWarning above, so
// both branches are testable without capturing a logger.
func requireTLSWarning(cfg Config) (msg string, ok bool) {
	if cfg.requireTLSWithoutTLS() && cfg.Environment == "development" {
		return "SMTP_REQUIRE_TLS is set but SMTP_TLS_MODE is off: plaintext mail is accepted, " +
			"TLS enforcement is inert (development only)", true
	}
	return "", false
}

// smtpConnectionCapWarning reports whether cfg's two SMTP connection caps
// contradict each other, and the message build should warn with when they
// do. With both enabled, a per-IP cap that is not lower than the global one
// is never the limit a source reaches first: one source can fill the global
// cap by itself, which is the starvation the per-IP cap exists to prevent.
// It is a warning rather than a Validate error because the daemon still
// runs correctly within both limits, and because zero, which disables
// either cap, has to stay a legitimate setting. Pure and side-effect free,
// like the warnings around it.
func smtpConnectionCapWarning(cfg Config) (msg string, ok bool) {
	if !cfg.roleServesSMTP() {
		return "", false
	}
	global, perIP := cfg.SMTPMaxConcurrentConnections, cfg.SMTPMaxConnectionsPerIP
	if global > 0 && perIP > 0 && perIP >= global {
		return fmt.Sprintf("SMTP_MAX_CONNECTIONS_PER_IP (%d) is not lower than SMTP_MAX_CONCURRENT_CONNECTIONS (%d): "+
			"a single source can hold every connection and keep all other senders out", perIP, global), true
	}
	return "", false
}

// registrationWarning reports whether cfg leaves account registration open
// on a production deployment, and the message build should warn with when
// it does. Pure and side-effect free so it can be tested directly against
// both branches without capturing a logger.
func registrationWarning(cfg Config) (msg string, ok bool) {
	if cfg.Environment == "production" && cfg.RegistrationToken == "" {
		return "REGISTRATION_TOKEN is empty: anyone can register on this host", true
	}
	return "", false
}

// signingKeys is the published key set derived from the one signer this
// process holds, or nil when it holds none. Deriving it here rather than
// letting a caller assemble it is what guarantees the key published at
// /.well-known/mailvault-webhook-keys is the public half of the key that
// actually signs: the id and the public key both come off the same Signer,
// so they cannot drift apart within a process. (Across processes they still
// can — that is what WEBHOOK_SIGNING_KEY's "same value on api and smtp" rule
// is for, and nothing at runtime can check it.)
func signingKeys(signer *websign.Signer) []api.SigningKey {
	if signer == nil {
		return nil
	}
	return []api.SigningKey{{
		ID:        signer.KeyID(),
		Alg:       "ed25519",
		PublicKey: signer.PublicKeyBase64(),
	}}
}

// webhookWarnings reports every webhook setting that weakens a defence,
// with the message build should warn with for each. Both of these are
// development-only settings that Validate either refuses outright
// (WEBHOOK_ALLOW_PRIVATE) or tolerates everywhere (WEBHOOK_ALLOW_INSECURE),
// and both are the kind of thing that gets set once for a local test and
// then inherited by an environment nobody re-reads. Pure and side-effect
// free, like requireTLSWarning and registrationWarning, so both branches are
// testable without capturing a logger.
//
// Each message names its own setting, because "endpoint screening is off" is
// not something an operator can act on and "WEBHOOK_ALLOW_PRIVATE is set" is.
func webhookWarnings(cfg Config) []string {
	var out []string
	if cfg.WebhookAllowInsecure {
		out = append(out, "WEBHOOK_ALLOW_INSECURE is set: http:// endpoints are permitted, "+
			"so encrypted mail may be posted over a plaintext connection (development only)")
	}
	if cfg.WebhookAllowPrivate {
		out = append(out, "WEBHOOK_ALLOW_PRIVATE is set: endpoint address screening is disabled, "+
			"so an endpoint URL may reach loopback, private and link-local addresses (development only)")
	}
	return out
}

// deps are the constructed collaborators Run needs. Splitting construction
// from the run loop lets tests inject already-bound listeners, which removes
// the bind-close-rebind race an address-based test would have.
type deps struct {
	log     *slog.Logger
	pool    *pgxpool.Pool
	httpLn  net.Listener
	smtpLn  net.Listener
	smtpSrv *smtpd.Server
	// smtpCfg is the exact smtpd.Config smtpSrv was built from, kept here
	// purely so a test can assert smtpCfg.Verifier is non-nil after build —
	// i.e. that build actually wires a real anti-spam pipeline into
	// production, not just that the values Config.verifyConfig/dnsResolver
	// project in isolation look right. Without this, the single line that
	// makes Task 10 live in production (smtpCfg.Verifier = verify.New(...)
	// in build, below) had no test that failed if it were deleted.
	smtpCfg smtpd.Config
	// relay is the forward.Relay build wired into the forwarding use case,
	// kept for exactly the same reason as smtpCfg above: without it, deleting
	// the "relaysmtp.New(cfg.relayConfig(), log)" line and leaving every
	// deployment on unconfiguredRelay — a daemon that binds, reports healthy
	// and 451s all mail — would fail no test.
	relay forward.Relay
	// resolver is the forward.Repository the SMTP side resolves recipients
	// through, and the one thing about a role that is otherwise invisible
	// from the outside: an all-role daemon must hold the in-process pg
	// repository and a smtp-role pod the HTTP client, and a build that
	// mixed them up would either put database credentials on the
	// internet-facing pod or send the single-binary deployment's every
	// RCPT TO out over HTTP to itself. Both still serve mail, so only the
	// dynamic type here tells them apart. Nil in the api role.
	resolver forward.Repository
	// poster is the forward.Poster build wired into the forwarding use case,
	// kept for exactly the same reason smtpCfg and relay are: a nil poster
	// is legal (it is what a development daemon with no WEBHOOK_SIGNING_KEY
	// gets), so deleting the wiring would leave every deployment silently
	// unable to deliver to endpoints — a permanent failure for any address
	// that has one — and fail no test. Nil in the api role, which binds no
	// mail port and delivers nothing.
	poster forward.Poster
	// endpoints is the endpoint use case wired into the API, and the
	// signing keys it publishes. Both are nil/empty unless this role serves
	// the API and holds a signing key; kept here because a nil either way
	// is silent — /v1/endpoints simply 404s and the well-known route serves
	// an empty list, on a daemon that otherwise looks correct.
	endpoints   api.EndpointService
	signingKeys []api.SigningKey
	// inboxes is the inbox use case, whose expiry job and held waits run
	// manages. Nil in the smtp role, which has no database.
	inboxes *inbox.UseCase
	// depositor is the forward.Depositor build wired into the forwarding use
	// case, kept for the same reason poster is: without it, mail to an
	// address with an inbox bounces. Nil in the api role.
	depositor forward.Depositor
	// handler is the daemon's HTTP handler, built by newRouter. run serves
	// it directly rather than calling newRouter itself, so a test that
	// constructs deps by hand controls exactly what HTTP surface is live.
	handler http.Handler
}

// Run starts the daemon and blocks until ctx is cancelled or a server fails.
// A cancelled context triggers a graceful shutdown bounded by
// cfg.ShutdownTimeout.
func Run(ctx context.Context, cfg Config) error {
	d, err := build(ctx, cfg)
	if err != nil {
		return err
	}
	if d.pool != nil {
		defer d.pool.Close()
	}
	return run(ctx, cfg, d)
}

// build constructs everything Run needs, failing fast on any misconfiguration.
//
// What it constructs depends on ROLE. Everything database-shaped
// hangs off roleServesAPI and everything mail-shaped off roleServesSMTP, so
// the api role never touches app/smtpd or the relay and the smtp role never
// names a pool, a migration or a pg repository — that absence is the whole
// point of the split, not an optimisation. The all role takes both branches
// and is byte-for-byte what this function did before roles existed.
func build(ctx context.Context, cfg Config) (deps, error) {
	log, err := logger.NewLogger("")
	if err != nil {
		return deps{}, fmt.Errorf("creating logger: %w", err)
	}
	log = log.With(
		slog.String("environment", cfg.Environment),
		slog.String("role", cfg.role()),
		slog.String("build_commit", BuildCommit),
		slog.String("build_time", BuildTime),
	)

	// Fail-closed by default (domain/endpoint's ValidateRecipient rejects
	// everything until it is set), so this runs before anything that could
	// create an endpoint exists — before the pool, before the use cases,
	// before any listener. Leaving it unset would make every `endpoint add`
	// fail with "age recipient validation is not wired", which is at least
	// loud; setting it late would be worse, because the window would be
	// invisible.
	validateRecipient := func(s string) error {
		_, err := agecrypt.ParseRecipient(s)
		return err
	}
	endpoint.ValidateRecipient = validateRecipient

	for _, msg := range webhookWarnings(cfg) {
		log.Warn(msg)
	}

	// The SSRF screen. Built on every role: the smtp role screens each
	// delivery, and the api role screens a URL at `endpoint add` before it
	// is ever stored. Config.Validate has already proven the deny list
	// parses, so a failure here is a Config built in code that skipped it.
	guard, err := egress.New(cfg.egressConfig())
	if err != nil {
		return deps{}, fmt.Errorf("building webhook egress guard: %w", err)
	}

	// The signer is what makes endpoint delivery possible at all, and an
	// absent key is a legal development posture (Config.Validate requires
	// one outside development on any role that delivers). With no signer
	// there is no poster and no endpoints use case, so /v1/endpoints stays
	// unmounted and no endpoint can be created — rather than endpoints
	// existing that this process would then fail to deliver to.
	var signer *websign.Signer
	if cfg.WebhookSigningKey != "" {
		signer, err = websign.NewSigner(cfg.WebhookSigningKey, cfg.WebhookSigningKeyID)
		if err != nil {
			return deps{}, fmt.Errorf("building webhook signer: %w", err)
		}
	} else {
		log.Warn("WEBHOOK_SIGNING_KEY is empty: endpoint delivery is not configured, " +
			"/v1/endpoints is unmounted and no webhook signature can be verified (development only)")
	}

	var (
		pool           *pgxpool.Pool
		pgForward      *pg.ForwardRepository
		accounts       *account.UseCase
		routes         *routing.UseCase
		healthRecorder api.EndpointHealthRecorder
		endpointRepo   *pg.EndpointRepository
		inboxes        *inbox.UseCase
	)

	// fail closes whatever has already been built and returns err. Only the
	// pool needs it: nothing else built below this point holds an operating
	// system resource until the listeners, which handle their own cleanup at
	// the one place either can fail.
	fail := func(err error) (deps, error) {
		if pool != nil {
			pool.Close()
		}
		return deps{}, err
	}

	if cfg.roleServesAPI() {
		pool, err = pgxpool.New(ctx, cfg.DatabaseURL)
		if err != nil {
			return deps{}, fmt.Errorf("connecting to database: %w", err)
		}

		// pgxpool.New only parses the DSN; it dials lazily. Without this ping, a
		// typo'd host or wrong credentials produce a process that binds both
		// ports, reports healthy, and then tempfails every inbound message — the
		// same "runs but silently refuses all mail" failure that Config.Validate
		// exists to catch for SMTP_RATE_BURST, just reachable a different way.
		pingCtx, pingCancel := context.WithTimeout(ctx, 5*time.Second)
		defer pingCancel()
		if err := pool.Ping(pingCtx); err != nil {
			return fail(fmt.Errorf("pinging database: %w", err))
		}

		// Applied here, after the ping proves the database is reachable and
		// before anything binds a port: a schema failure must stop startup, not
		// surface as every query failing on a daemon that already reports
		// healthy. Nothing else in this repo applies migrations, so the README's
		// "build it and run it" is only true because of these lines.
		if cfg.DatabaseMigrate {
			if err := migrate(cfg.DatabaseURL); err != nil {
				return fail(err)
			}
			log.Info("database schema applied")
		}

		pgForward = pg.NewForwardRepository(pool)
		accounts = account.New(pg.NewAccountRepository(pool), log)
		routes = routing.New(pg.NewRoutingRepository(pool), dnsResolver(cfg.VerifyDNSResolver), log)
		endpointRepo = pg.NewEndpointRepository(pool)
		// *pg.EndpointRepository satisfies api.EndpointHealthRecorder
		// directly — no adapter needed here; the pg.EndpointHealth adapter
		// exists only for gateways/poster/http's narrower, clockless
		// Recorder shape.
		healthRecorder = endpointRepo

		inboxCfg := cfg.inboxConfig()
		inboxCfg.ValidateRecipient = validateRecipient
		inboxes = inbox.New(pg.NewInboxRepository(pool), inboxCfg, log)
	}

	// Recipient resolution, built before the poster because the poster's
	// health Recorder depends on which of the two shapes this role got.
	var (
		resolver forward.Repository
		// resolverClient is the same client under a concrete type, non-nil
		// on the smtp role only. It implements both ResolveRecipient and
		// RecordOutcome, which is what lets a pod with no database
		// credentials report endpoint health back over the internal API.
		resolverClient *resolverapi.Client
	)
	if cfg.roleServesSMTP() {
		if cfg.roleServesAPI() {
			// Both halves in one process: resolve against the database
			// directly. This is the same repository the api role hands to
			// /internal/v1/resolve, so the two deployments can never
			// disagree about what a recipient resolves to. pgForward is
			// non-nil here — roleServesAPI is what built it.
			resolver = pgForward
		} else {
			// No database credentials in this process at all: the recipient
			// lookup is an HTTP call to the api role. A failure
			// here is a startup error, not a degraded daemon.
			resolverClient, err = resolverapi.New(cfg.resolverConfig(), log)
			if err != nil {
				return fail(err)
			}
			resolver = resolverClient
		}
	}

	// The poster is both forward.Poster (delivery) and endpoint.Challenger
	// (the verification handshake), so one is built for every role that does
	// either — which, once a signer exists, is every role.
	//
	// Its Recorder is the one piece that differs by role, and it is the
	// whole reason the split works: a role that owns the database writes
	// health straight to it, and the smtp role — which deliberately holds no
	// database credentials — reports outcomes back over the same internal
	// HTTP surface it already resolves recipients through. Wiring the wrong
	// one is invisible: delivery still works, health silently stops being
	// recorded.
	var (
		poster    *posterhttp.Poster
		delivery  forward.Poster      // a literal nil unless poster was built
		endpoints api.EndpointService // ditto; a typed nil would mount the routes and panic
	)
	if signer != nil {
		// Never a typed nil: posterhttp.Recorder is checked for interface
		// nil, and a nil *pg.EndpointHealth would pass that and panic.
		var recorder posterhttp.Recorder
		switch {
		case endpointRepo != nil:
			// all and api: straight to the database this process owns.
			recorder = pg.NewEndpointHealth(endpointRepo)
		case resolverClient != nil:
			// smtp: back over /internal/v1/endpoint-health, the same client
			// and the same token recipient resolution already uses.
			recorder = resolverClient
		}

		poster, err = posterhttp.New(posterhttp.Config{
			Guard:    guard,
			Signer:   signer,
			MaxBytes: cfg.WebhookMaxBytes,
			Log:      log,
			Recorder: recorder,
		})
		if err != nil {
			return fail(fmt.Errorf("building webhook poster: %w", err))
		}
		delivery = poster

		if endpointRepo != nil {
			endpoints = endpoint.New(endpointRepo, poster, guard, log)
		}
	}

	if msg, ok := registrationWarning(cfg); ok {
		log.Warn(msg)
	}

	var (
		relay   forward.Relay
		smtpCfg smtpd.Config
		smtpSrv *smtpd.Server
		smtpLn  net.Listener
		deposit forward.Depositor // a literal nil unless this role serves SMTP
	)

	if cfg.roleServesSMTP() {
		if msg, ok := requireTLSWarning(cfg); ok {
			log.Warn(msg)
		}
		if msg, ok := smtpConnectionCapWarning(cfg); ok {
			log.Warn(msg)
		}

		if cfg.RelayAddress == "" {
			log.Warn("RELAY_ADDRESS is empty: every inbound message will be tempfailed (development only)")
			relay = unconfiguredRelay{}
		} else {
			relay, err = relaysmtp.New(cfg.relayConfig(), log)
			if err != nil {
				return fail(err)
			}
		}

		// The depositor encrypts here, in the process that received the
		// message. Only its sink differs by role: the inbox use case where
		// the database is, and otherwise the api role over the internal API.
		var sink depositor.Sink
		if inboxes != nil {
			sink = inboxes
		} else {
			sink = resolverClient
		}
		deposit, err = depositor.New(depositor.Config{
			Sink:            sink,
			MaxMessageBytes: cfg.InboxMaxMessageBytes,
			Log:             log,
		})
		if err != nil {
			return fail(fmt.Errorf("building inbox depositor: %w", err))
		}

		// delivery is the poster, or a literal nil when this deployment has
		// no signing key. Nil is not benign: forward.Deliver permanently
		// fails any message whose recipient has endpoints attached rather
		// than forwarding it and letting the customer believe a webhook
		// fired. Config.Validate is what keeps that unreachable outside
		// development.
		uc := forward.New(resolver, relay, delivery, deposit, cfg.forwardConfig(), log)

		smtpCfg = cfg.smtpConfig()
		smtpCfg.Verifier = verify.New(cfg.verifyConfig(), dnsResolver(cfg.VerifyDNSResolver), log)

		smtpSrv, err = smtpd.New(smtpCfg, uc, log)
		if err != nil {
			return fail(err)
		}

		// Bind the SMTP listener before HTTP: it is the one that may need to wrap
		// the socket in TLS, and a certificate problem should surface before
		// anything else is running. Going through smtpSrv.Listen(), rather than
		// smtpd.Listen(cfg.smtpConfig()) again, guarantees this listener was built
		// from the exact same Config as smtpSrv itself — projecting cfg a second
		// time here would be a second, independent chance for the two to diverge.
		smtpLn, err = smtpSrv.Listen()
		if err != nil {
			return fail(err)
		}
	}

	// Every role serves HTTP, if only so /healthz can answer a liveness
	// probe: the smtp role's listener carries nothing else.
	var handler http.Handler
	if cfg.roleServesAPI() {
		handler = newRouter(cfg, accounts, routes, pgForward, healthRecorder, endpoints, inboxes, signingKeys(signer), log)
	} else {
		handler = healthOnlyHandler()
	}

	httpLn, err := net.Listen("tcp", cfg.HTTPAddress)
	if err != nil {
		if smtpLn != nil {
			_ = smtpLn.Close()
		}
		return fail(fmt.Errorf("listening on %s: %w", cfg.HTTPAddress, err))
	}

	return deps{
		log: log, pool: pool, httpLn: httpLn, smtpLn: smtpLn,
		smtpSrv: smtpSrv, smtpCfg: smtpCfg, relay: relay,
		resolver: resolver, poster: delivery,
		endpoints: endpoints, signingKeys: signingKeys(signer),
		inboxes: inboxes, depositor: deposit,
		handler: handler,
	}, nil
}

// migrate applies the embedded migrations over a connection of its own.
//
// pg.MigrateUp's contract requires a dedicated, short-lived *sql.DB the
// caller closes — golang-migrate holds one connection out of the pool for
// advisory locking for the life of the *sql.DB, which on the shared
// application pool would leak a connection per call (see MigrateUp's doc
// comment, and the rolling-deploy connection exhaustion it records). So this
// opens its own, caps it at one connection since migrations are serial
// anyway, and closes it before returning.
func migrate(dsn string) error {
	db, err := sql.Open("pgx", dsn)
	if err != nil {
		return fmt.Errorf("opening migration connection: %w", err)
	}
	db.SetMaxOpenConns(1)
	defer func() { _ = db.Close() }()

	if err := pg.MigrateUp(db); err != nil {
		return fmt.Errorf("applying migrations: %w", err)
	}
	return nil
}

// run serves whichever listeners build created, until ctx is cancelled or
// one of them fails. The api role has no SMTP server or listener at all, so
// every use of either is guarded: serving nil would panic, and shutting down
// a server that was never started would too.
func run(ctx context.Context, cfg Config, d deps) error {
	// No WriteTimeout: see Config.HTTPReadTimeout.
	srv := &http.Server{
		Handler:           d.handler,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       cfg.HTTPReadTimeout,
		IdleTimeout:       cfg.HTTPIdleTimeout,
	}

	if d.inboxes != nil {
		// Its own context, so that the job also stops when a server fails and
		// run returns with ctx still live.
		expiryCtx, stopExpiry := context.WithCancel(ctx)
		defer stopExpiry()
		go d.inboxes.RunExpiry(expiryCtx, inboxExpiryInterval)

		// A held listing may outlast SHUTDOWN_TIMEOUT. Releasing them as the
		// server starts to drain answers them instead of cutting them off.
		srv.RegisterOnShutdown(d.inboxes.Shutdown)
	}

	errCh := make(chan error, 2)

	go func() {
		d.log.Info("http server listening", slog.String("addr", d.httpLn.Addr().String()))
		if err := srv.Serve(d.httpLn); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- fmt.Errorf("http server: %w", err)
		}
	}()

	if d.smtpSrv != nil && d.smtpLn != nil {
		go func() {
			if err := d.smtpSrv.Serve(d.smtpLn); err != nil {
				errCh <- fmt.Errorf("smtp server: %w", err)
			}
		}()
	}

	select {
	case err := <-errCh:
		return err
	case <-ctx.Done():
	}

	d.log.Info("shutting down")
	shutdownCtx, cancel := context.WithTimeout(context.Background(), cfg.ShutdownTimeout)
	defer cancel()

	// SMTP first: it holds long-lived sessions that may still be writing to the
	// database, so draining it before anything else keeps a message mid-delivery
	// from being cut off. The api role has none to drain.
	var smtpErr error
	if d.smtpSrv != nil {
		smtpErr = d.smtpSrv.Shutdown(shutdownCtx)
	}

	// A fresh budget: the SMTP drain above may have consumed all of the shared
	// one, and handing http.Server an already-expired context makes it return
	// DeadlineExceeded for something as ordinary as a health probe connecting
	// as we shut down.
	httpCtx, httpCancel := context.WithTimeout(context.Background(), cfg.ShutdownTimeout)
	defer httpCancel()

	httpErr := srv.Shutdown(httpCtx)
	if errors.Is(httpErr, context.DeadlineExceeded) {
		d.log.Warn("http graceful shutdown timed out, closing connections",
			slog.String("error", httpErr.Error()))
		// http.Server.Close, unlike go-smtp's, genuinely severs live connections.
		if closeErr := srv.Close(); closeErr != nil {
			return errors.Join(smtpErr, fmt.Errorf("force-closing http server: %w", closeErr))
		}
		httpErr = nil
	}

	return errors.Join(smtpErr, httpErr)
}
