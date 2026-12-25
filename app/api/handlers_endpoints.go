package api

import (
	"net/http"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/mailvault/mailvault/domain/endpoint"
)

// endpointJSON is the wire shape of an HTTP delivery endpoint.
//
// There is deliberately no verify_token field, at any level of this API. The
// token proves an endpoint accepted a challenge; exposing it would let
// anyone who can read one response replay a verification.
type endpointJSON struct {
	ID           string     `json:"id"`
	Name         string     `json:"name"`
	URL          string     `json:"url"`
	AgeRecipient string     `json:"age_recipient"`
	Encrypt      bool       `json:"encrypt"`
	Format       string     `json:"format"`
	State        string     `json:"state"`
	VerifiedAt   *time.Time `json:"verified_at"`

	ConsecutiveFailures int        `json:"consecutive_failures"`
	LastSuccessAt       *time.Time `json:"last_success_at"`
	LastFailureAt       *time.Time `json:"last_failure_at"`
	LastError           string     `json:"last_error"`

	// Version counts edits to the configuration. A client sends it back on
	// PATCH to have its edit refused if someone else edited first.
	Version int64 `json:"version"`

	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

func toEndpointJSON(e endpoint.Endpoint) endpointJSON {
	return endpointJSON{
		ID:           e.ID,
		Name:         e.Name,
		URL:          e.URL,
		AgeRecipient: e.AgeRecipient,
		Encrypt:      e.Encrypt,
		Format:       e.Format,
		State:        e.State,
		VerifiedAt:   e.VerifiedAt,

		ConsecutiveFailures: e.ConsecutiveFailures,
		LastSuccessAt:       e.LastSuccessAt,
		LastFailureAt:       e.LastFailureAt,
		LastError:           e.LastError,

		Version: e.Version,

		CreatedAt: e.CreatedAt,
		UpdatedAt: e.UpdatedAt,
	}
}

// endpointRequest is the wire shape of a create request. A plain bool is
// right here: POST /v1/endpoints creates something that did not exist, so an
// omitted encrypt cannot turn encryption off — it declines to turn it on,
// and the use case then refuses the request outright unless a key was
// supplied (endpoint.ErrKeyRequired).
type endpointRequest struct {
	Name         string `json:"name"`
	URL          string `json:"url"`
	AgeRecipient string `json:"age_recipient"`
	Encrypt      bool   `json:"encrypt"`
	Format       string `json:"format"`
}

func (req endpointRequest) input() endpoint.Input {
	return endpoint.Input{
		Name:         req.Name,
		URL:          req.URL,
		AgeRecipient: req.AgeRecipient,
		Encrypt:      req.Encrypt,
		Format:       req.Format,
	}
}

// updateEndpointRequest is the full replacement body for
// PATCH /v1/endpoints/{id}. The use case preserves the existing name itself
// (renaming is not supported), so name is accepted and ignored rather than
// rejected — the SDK sends the whole object back.
//
// Encrypt is a pointer for the same reason updateAddressRequest.Enabled is,
// and for a worse consequence. PATCH reads as a partial update to most
// client authors, while this endpoint replaces the whole configuration: a
// body of {"url":…,"format":…} would decode encrypt to false, the use case
// would clear the stored age recipient, and the endpoint would start
// receiving mail in the clear with a 200 in reply. Spec §10 says
// unencrypted delivery "must never be the default and must never be
// selected implicitly by the absence of a key"; an omitted field selecting
// it is exactly that, so an omitted field is refused instead.
//
// Version is the other consequence of replacing everything: a client that
// read the endpoint, changed one field and sends the rest back as it read
// it undoes whatever was edited in between. Sending the version it read
// makes that a 409 instead. It is optional, and omitted or zero means
// "replace whatever is there", which is what this route did before the
// field existed.
type updateEndpointRequest struct {
	Name         string `json:"name"`
	URL          string `json:"url"`
	AgeRecipient string `json:"age_recipient"`
	Encrypt      *bool  `json:"encrypt"`
	Format       string `json:"format"`
	Version      int64  `json:"version"`
}

func (req updateEndpointRequest) input() endpoint.Input {
	return endpoint.Input{
		Name:         req.Name,
		URL:          req.URL,
		AgeRecipient: req.AgeRecipient,
		Encrypt:      req.Encrypt != nil && *req.Encrypt,
		Format:       req.Format,
	}
}

func (h *handler) createEndpoint(w http.ResponseWriter, r *http.Request) {
	user, ok := h.user(w, r)
	if !ok {
		return
	}
	var req endpointRequest
	if !h.decode(w, r, &req) {
		return
	}
	e, err := h.endpoints.Add(r.Context(), user.ID, req.input())
	if err != nil {
		h.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusCreated, toEndpointJSON(e))
}

func (h *handler) listEndpoints(w http.ResponseWriter, r *http.Request) {
	user, ok := h.user(w, r)
	if !ok {
		return
	}
	items, err := h.endpoints.List(r.Context(), user.ID)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	out := make([]endpointJSON, 0, len(items))
	for _, e := range items {
		out = append(out, toEndpointJSON(e))
	}
	writeJSON(w, http.StatusOK, out)
}

func (h *handler) getEndpoint(w http.ResponseWriter, r *http.Request) {
	user, ok := h.user(w, r)
	if !ok {
		return
	}
	e, err := h.endpoints.Get(r.Context(), user.ID, chi.URLParam(r, "id"))
	if err != nil {
		h.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, toEndpointJSON(e))
}

func (h *handler) updateEndpoint(w http.ResponseWriter, r *http.Request) {
	user, ok := h.user(w, r)
	if !ok {
		return
	}
	var req updateEndpointRequest
	if !h.decode(w, r, &req) {
		return
	}
	// Required — see updateEndpointRequest. Never defaulted either way:
	// defaulting to false disables encryption silently, and defaulting to
	// true would demand a key the caller never mentioned.
	if req.Encrypt == nil {
		writeError(w, http.StatusBadRequest, codeValidation, "encrypt is required")
		return
	}
	if req.Version < 0 {
		writeError(w, http.StatusBadRequest, codeValidation, "version must be the version of the endpoint that was read")
		return
	}
	e, err := h.endpoints.Update(r.Context(), user.ID, chi.URLParam(r, "id"), req.input(), req.Version)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, toEndpointJSON(e))
}

// verifyEndpoint re-runs the verification handshake on demand. A failure
// here maps through mapError to endpoint.ErrNotVerified, whose message is
// the one place this package deliberately breaks from fixed error text: see
// respond.go for why the challenge failure text belongs in this response.
func (h *handler) verifyEndpoint(w http.ResponseWriter, r *http.Request) {
	user, ok := h.user(w, r)
	if !ok {
		return
	}
	e, err := h.endpoints.Verify(r.Context(), user.ID, chi.URLParam(r, "id"))
	if err != nil {
		h.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, toEndpointJSON(e))
}

func (h *handler) deleteEndpoint(w http.ResponseWriter, r *http.Request) {
	user, ok := h.user(w, r)
	if !ok {
		return
	}
	if err := h.endpoints.Delete(r.Context(), user.ID, chi.URLParam(r, "id")); err != nil {
		h.fail(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// SigningKey is one published verification key: an id, an alg, and the
// base64-encoded public half of a websign.Signer. Never anything that could
// sign — see Config.SigningKeys.
type SigningKey struct {
	ID        string `json:"id"`
	Alg       string `json:"alg"`
	PublicKey string `json:"public_key"`
}

// webhookKeys answers GET /.well-known/mailvault-webhook-keys. It is
// unauthenticated on purpose: a receiver must be able to fetch the key that
// verifies our signatures before it has an account, and a public key is
// public. See router.go for why it sits outside every auth middleware.
func (h *handler) webhookKeys(w http.ResponseWriter, r *http.Request) {
	keys := h.signingKeys
	if keys == nil {
		keys = []SigningKey{}
	}
	writeJSON(w, http.StatusOK, struct {
		Keys []SigningKey `json:"keys"`
	}{Keys: keys})
}
