package api

import (
	"net/http"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/mailvault/mailvault/domain/account"
)

// userJSON is the wire shape of an account holder.
type userJSON struct {
	ID        string    `json:"id"`
	Email     string    `json:"email"`
	CreatedAt time.Time `json:"created_at"`
}

func toUserJSON(u account.User) userJSON {
	return userJSON{ID: u.ID, Email: u.Email, CreatedAt: u.CreatedAt}
}

// apiKeyJSON is the wire shape of an API key. APIKey holds the plaintext and
// is populated on exactly two responses — registration and key creation —
// because those are the only two moments the plaintext exists; `omitempty`
// keeps it out of every listing.
type apiKeyJSON struct {
	ID         string     `json:"id"`
	Name       string     `json:"name"`
	CreatedAt  time.Time  `json:"created_at"`
	LastUsedAt *time.Time `json:"last_used_at"`
	APIKey     string     `json:"api_key,omitempty"`
}

func toAPIKeyJSON(k account.APIKey) apiKeyJSON {
	return apiKeyJSON{ID: k.ID, Name: k.Name, CreatedAt: k.CreatedAt, LastUsedAt: k.LastUsedAt}
}

type registerRequest struct {
	Email string `json:"email"`
}

type registerResponse struct {
	User   userJSON `json:"user"`
	APIKey string   `json:"api_key"`
}

type meResponse struct {
	User userJSON `json:"user"`
}

type createKeyRequest struct {
	Name string `json:"name"`
}

// register creates an account and hands back its first key.
func (h *handler) register(w http.ResponseWriter, r *http.Request) {
	var req registerRequest
	if !h.decode(w, r, &req) {
		return
	}

	user, key, err := h.accounts.Register(r.Context(), req.Email)
	if err != nil {
		h.fail(w, r, err)
		return
	}

	writeJSON(w, http.StatusCreated, registerResponse{User: toUserJSON(user), APIKey: key})
}

// me returns the account the presented key belongs to.
func (h *handler) me(w http.ResponseWriter, r *http.Request) {
	user, ok := h.user(w, r)
	if !ok {
		return
	}
	writeJSON(w, http.StatusOK, meResponse{User: toUserJSON(user)})
}

// listKeys returns the caller's non-revoked keys, never their plaintext.
func (h *handler) listKeys(w http.ResponseWriter, r *http.Request) {
	user, ok := h.user(w, r)
	if !ok {
		return
	}

	keys, err := h.accounts.ListKeys(r.Context(), user.ID)
	if err != nil {
		h.fail(w, r, err)
		return
	}

	out := make([]apiKeyJSON, 0, len(keys))
	for _, k := range keys {
		out = append(out, toAPIKeyJSON(k))
	}
	writeJSON(w, http.StatusOK, out)
}

// createKey mints an additional key. The plaintext in this response is the
// only copy that will ever exist.
func (h *handler) createKey(w http.ResponseWriter, r *http.Request) {
	user, ok := h.user(w, r)
	if !ok {
		return
	}

	var req createKeyRequest
	if !h.decode(w, r, &req) {
		return
	}

	key, plaintext, err := h.accounts.CreateKey(r.Context(), user.ID, req.Name)
	if err != nil {
		h.fail(w, r, err)
		return
	}

	out := toAPIKeyJSON(key)
	out.APIKey = plaintext
	writeJSON(w, http.StatusCreated, out)
}

// revokeKey revokes one of the caller's keys, including the one in use.
func (h *handler) revokeKey(w http.ResponseWriter, r *http.Request) {
	user, ok := h.user(w, r)
	if !ok {
		return
	}

	if err := h.accounts.RevokeKey(r.Context(), user.ID, chi.URLParam(r, "id")); err != nil {
		h.fail(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
