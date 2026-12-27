// Package api is the management REST API: registration, API keys, domains
// and the addresses that forward mail. It speaks JSON over chi and nothing
// else — every decision about what is valid, what already exists and what a
// user owns belongs to domain/account and domain/routing, and this package's
// only job is to translate those outcomes into status codes and one stable
// error envelope.
//
// The Accounts and Routing interfaces below are declared here, at the
// consumer, rather than exported from the domain packages, mirroring
// app/smtpd's Deliverer: *account.UseCase and *routing.UseCase satisfy them
// structurally with no adapter, and the handler tests run against fakes with
// no database in sight.
package api

import (
	"context"
	"encoding/json"
	"log/slog"
	"net/http"

	"github.com/go-chi/chi/v5"
	"github.com/go-chi/chi/v5/middleware"
	"github.com/mailvault/mailvault/domain/account"
	"github.com/mailvault/mailvault/domain/endpoint"
	"github.com/mailvault/mailvault/domain/forward"
	"github.com/mailvault/mailvault/domain/routing"
)

// maxBodyBytes caps a request body. Every body this API accepts is a small
// object; 64 KiB is far above the largest legitimate one (ten destination
// addresses) and far below anything worth buffering from a hostile client.
const maxBodyBytes = 64 << 10

// Config is the API's deployment-specific behaviour.
type Config struct {
	// RegistrationToken, when non-empty, is required in the
	// X-Registration-Token header on POST /v1/register. Empty leaves
	// registration open.
	RegistrationToken string

	// InternalToken, when non-empty, is required as a bearer token on
	// /internal/v1/*. Empty — the default — leaves every /internal/* path
	// unmounted: see NewRouter. Whoever holds it can write ciphertext into
	// any inbox: see depositInbox for what a leaked one allows.
	InternalToken string

	// MXHost is the hostname this deployment receives mail on, echoed back in
	// a domain's DNS instructions so a client can tell the owner where to
	// point their MX record. A client cannot work this out for itself: the
	// API's own address says nothing about where mail is accepted.
	//
	// Empty omits the field. That is the honest answer for a deployment that
	// has not declared an MX, and far better than a guess — a wrong MX record
	// silently black-holes every message sent to the domain.
	MXHost string

	// SigningKeys are the published Ed25519 verification keys served at
	// GET /.well-known/mailvault-webhook-keys: an id, an alg and a base64
	// public key, never anything that could sign. This is inert published
	// data rather than a collaborator, which is why it lives on Config
	// instead of being threaded into NewRouter as another parameter.
	SigningKeys []SigningKey

	// InboxMaxMessageBytes is the largest ciphertext an inbox accepts. It
	// sizes the internal deposit route's body limit; the limit itself is the
	// inbox use case's to enforce. 0 means 8 MiB.
	InboxMaxMessageBytes int64
}

// Accounts is the slice of the account use case this API needs.
type Accounts interface {
	Register(ctx context.Context, email string) (account.User, string, error)
	Authenticate(ctx context.Context, key string) (account.User, account.APIKey, error)
	TouchKey(ctx context.Context, keyID string) error
	CreateKey(ctx context.Context, userID, name string) (account.APIKey, string, error)
	ListKeys(ctx context.Context, userID string) ([]account.APIKey, error)
	RevokeKey(ctx context.Context, userID, keyID string, force bool) error
}

// Routing is the slice of the routing use case this API needs.
type Routing interface {
	AddDomain(ctx context.Context, userID, name string) (routing.Domain, error)
	ListDomains(ctx context.Context, userID string, q routing.DomainQuery) ([]routing.Domain, error)
	GetDomain(ctx context.Context, userID, id string) (routing.Domain, error)
	DeleteDomain(ctx context.Context, userID, id string) error
	VerifyDomain(ctx context.Context, userID, id string) (routing.Domain, error)

	AddAddress(ctx context.Context, userID, domainID string, localPart *string, destinations, endpointIDs []string, inboxID *string) (routing.Address, error)
	ListAddresses(ctx context.Context, userID string, q routing.AddressQuery) ([]routing.Address, error)
	GetAddress(ctx context.Context, userID, id string) (routing.Address, error)
	UpdateAddress(ctx context.Context, userID, id string, destinations, endpointIDs []string, inboxID *string, enabled bool, ifVersion int64) (routing.Address, error)
	DeleteAddress(ctx context.Context, userID, id string) error
}

// EndpointService is the slice of the endpoint use case this API needs,
// declared here for the same reason Accounts and Routing are:
// *endpoint.UseCase satisfies it structurally, with no adapter, and the
// handler tests run against a fake with no database in sight.
type EndpointService interface {
	Add(ctx context.Context, userID string, in endpoint.Input) (endpoint.Endpoint, error)
	List(ctx context.Context, userID string) ([]endpoint.Endpoint, error)
	Get(ctx context.Context, userID, id string) (endpoint.Endpoint, error)
	GetByName(ctx context.Context, userID, name string) (endpoint.Endpoint, error)
	Update(ctx context.Context, userID, id string, in endpoint.Input, ifVersion int64) (endpoint.Endpoint, error)
	Verify(ctx context.Context, userID, id string) (endpoint.Endpoint, error)
	Delete(ctx context.Context, userID, id string) error
}

// handler carries the collaborators every route needs. It exists so the
// handlers can stay methods with a two-argument signature instead of
// closures over four values.
type handler struct {
	accounts               Accounts
	routing                Routing
	resolver               forward.Repository
	endpointHealthRecorder EndpointHealthRecorder
	endpoints              EndpointService
	inboxes                InboxService
	mxHost                 string
	signingKeys            []SigningKey
	depositBodyLimit       int64
	log                    *slog.Logger
}

// Services are the collaborators the API is built on, by name: several are
// optional and a route exists only where its own is present, which a
// position in an argument list could not say.
//
// Accounts and Routing serve the account and address routes. Each of the
// others may be left nil, and a nil one means its routes are not mounted:
// see NewRouter. Leave a field unset rather than assigning it a nil pointer
// of a concrete type, which is not a nil interface and would mount routes
// that panic.
type Services struct {
	Accounts Accounts
	Routing  Routing
	// Resolver answers /internal/v1/resolve.
	Resolver forward.Repository
	// EndpointHealth records what /internal/v1/endpoint-health reports.
	EndpointHealth EndpointHealthRecorder
	// Endpoints serves /v1/endpoints.
	Endpoints EndpointService
	// Inboxes serves /v1/inboxes and /internal/v1/inbox-messages.
	Inboxes InboxService
}

// NewRouter builds the API. Beyond /v1 it mounts exactly one more thing at
// the root: the unauthenticated /.well-known/mailvault-webhook-keys key
// discovery route (see below). Everything operational — /healthz and any
// other liveness surface — stays the daemon's, not this package's.
//
// /internal/v1/* is the split-deployment surface the smtp role calls
// instead of holding database credentials of its own: resolve (a recipient
// lookup), endpoint-health (a delivery outcome report) and inbox-messages (an
// encrypted message to store) are each mounted only when both
// cfg.InternalToken and their own collaborator (Resolver, EndpointHealth and
// Inboxes respectively) are non-empty/non-nil. A deployment that configures
// no collaborator gets no internal surface at all: the paths 404 through the
// same envelope as any other unknown route, rather than existing but refusing
// every token, or existing and panicking on a nil collaborator. The routes are gated independently, so a
// deployment can wire one without the others.
//
// /v1/endpoints is gated the same way, on Endpoints alone: it needs no
// separate token because it sits inside the same bearer-key group as every
// other /v1/* route, so a deployment that has not wired endpoint delivery
// simply gets no surface for configuring it.
//
// /v1/inboxes is gated in the same way, on Inboxes alone.
func NewRouter(cfg Config, s Services, log *slog.Logger) http.Handler {
	h := &handler{
		accounts:               s.Accounts,
		routing:                s.Routing,
		resolver:               s.Resolver,
		endpointHealthRecorder: s.EndpointHealth,
		endpoints:              s.Endpoints,
		inboxes:                s.Inboxes,
		mxHost:                 cfg.MXHost,
		signingKeys:            cfg.SigningKeys,
		depositBodyLimit:       depositBodyLimit(cfg.InboxMaxMessageBytes),
		log:                    log,
	}

	r := chi.NewRouter()
	r.Use(middleware.RequestID)
	// middleware.RealIP is deliberately absent. It is deprecated in chi
	// (GHSA-3fxj-6jh8-hvhx and friends) because it rewrites r.RemoteAddr
	// from headers any client can forge, and nothing in this package reads
	// RemoteAddr — so it would buy a spoofing vector and no capability. A
	// deployment that terminates behind a trusted proxy and wants the real
	// client address should resolve it there, once, where the trust boundary
	// actually is.
	r.Use(recoverer(log))

	r.NotFound(func(w http.ResponseWriter, _ *http.Request) {
		writeError(w, http.StatusNotFound, codeNotFound, "no such endpoint")
	})
	r.MethodNotAllowed(func(w http.ResponseWriter, _ *http.Request) {
		writeError(w, http.StatusMethodNotAllowed, codeMethodNotAllowed, "that method is not allowed on this endpoint")
	})

	// Registration is the only unauthenticated /v1 route: it is where a
	// caller gets its first key.
	r.Group(func(r chi.Router) {
		r.Use(registrationGate(cfg.RegistrationToken))
		r.Post("/v1/register", h.register)
	})

	// The signing-key discovery route sits outside every auth middleware, on
	// purpose: a receiver must be able to fetch the key that verifies our
	// signatures before it has an account of its own, and a public key is
	// public. Mounted unconditionally — an empty cfg.SigningKeys just
	// renders an empty list, which is the honest answer for a deployment
	// that has not configured one, not a 404 that would make a receiver
	// wonder whether it asked the right host.
	r.Get("/.well-known/mailvault-webhook-keys", h.webhookKeys)

	r.Group(func(r chi.Router) {
		r.Use(requireAuth(s.Accounts, log))

		r.Get("/v1/me", h.me)

		r.Get("/v1/keys", h.listKeys)
		r.Post("/v1/keys", h.createKey)
		r.Delete("/v1/keys/{id}", h.revokeKey)

		r.Get("/v1/domains", h.listDomains)
		r.Post("/v1/domains", h.addDomain)
		r.Get("/v1/domains/{id}", h.getDomain)
		r.Delete("/v1/domains/{id}", h.deleteDomain)
		r.Post("/v1/domains/{id}/verify", h.verifyDomain)

		r.Get("/v1/addresses", h.listAddresses)
		r.Post("/v1/addresses", h.addAddress)
		r.Get("/v1/addresses/{id}", h.getAddress)
		r.Put("/v1/addresses/{id}", h.updateAddress)
		r.Delete("/v1/addresses/{id}", h.deleteAddress)

		// Gated on endpoints alone: a literal nil (the default for a
		// deployment that has not wired endpoint delivery) leaves this
		// surface unmounted rather than existing and panicking on first use.
		if s.Endpoints != nil {
			r.Route("/v1/endpoints", func(r chi.Router) {
				r.Post("/", h.createEndpoint)
				r.Get("/", h.listEndpoints)
				r.Get("/{id}", h.getEndpoint)
				r.Patch("/{id}", h.updateEndpoint)
				r.Delete("/{id}", h.deleteEndpoint)
				r.Post("/{id}/verify", h.verifyEndpoint)
			})
		}

		if s.Inboxes != nil {
			r.Route("/v1/inboxes", func(r chi.Router) {
				r.Post("/", h.createInbox)
				r.Get("/", h.listInboxes)
				r.Get("/{id}", h.getInbox)
				r.Delete("/{id}", h.deleteInbox)
				r.Get("/{id}/messages", h.listMessages)
				r.Get("/{id}/messages/{seq}", h.getMessage)
				r.Delete("/{id}/messages/{seq}", h.deleteMessage)
			})
		}
	})

	// The internal recipient-resolve route: only for a split deployment's
	// SMTP role, and only once both halves of that deployment are actually
	// present. See the doc comment above.
	if cfg.InternalToken != "" && s.Resolver != nil {
		r.Group(func(r chi.Router) {
			r.Use(requireInternalToken(cfg.InternalToken))
			r.Get("/internal/v1/resolve", h.resolve)
		})
	}

	// The internal delivery-health route: gated independently of resolve, on
	// exactly the same shape — a deployment can report health without also
	// resolving over HTTP (the all-in-one role, say), or vice versa.
	if cfg.InternalToken != "" && s.EndpointHealth != nil {
		r.Group(func(r chi.Router) {
			r.Use(requireInternalToken(cfg.InternalToken))
			r.Post("/internal/v1/endpoint-health", h.endpointHealth)
		})
	}

	// The internal deposit route: gated independently too, on the same shape.
	if cfg.InternalToken != "" && s.Inboxes != nil {
		r.Group(func(r chi.Router) {
			r.Use(requireInternalToken(cfg.InternalToken))
			r.Post("/internal/v1/inbox-messages", h.depositInbox)
		})
	}

	return r
}

// fail writes the response for err. Only an unmapped error is logged: the
// mapped ones are the API working as designed, and logging them would bury
// the failures that matter under a user's typos.
func (h *handler) fail(w http.ResponseWriter, r *http.Request, err error) {
	status, code, msg := mapError(err)
	if status == http.StatusInternalServerError {
		h.log.ErrorContext(r.Context(), "unhandled error serving request",
			"path", r.URL.Path, "error", err)
	}
	writeError(w, status, code, msg)
}

// user returns the authenticated user. Every route that calls it sits behind
// requireAuth, so the miss is impossible; it is handled rather than asserted
// because a routing mistake should be a 401, not a panic.
func (h *handler) user(w http.ResponseWriter, r *http.Request) (account.User, bool) {
	u, ok := UserFrom(r.Context())
	if !ok {
		writeError(w, http.StatusUnauthorized, codeUnauthorized, msgUnauthorized)
		return account.User{}, false
	}
	return u, true
}

// decode reads a JSON request body into dst. Unknown fields are rejected so
// a misspelled key is a visible 400 rather than a silently ignored setting,
// and the body is capped before a byte of it is buffered.
func (h *handler) decode(w http.ResponseWriter, r *http.Request, dst any) bool {
	r.Body = http.MaxBytesReader(w, r.Body, maxBodyBytes)
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		writeError(w, http.StatusBadRequest, codeValidation,
			"request body must be a JSON object with only the documented fields")
		return false
	}
	return true
}
