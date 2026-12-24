package api

import (
	"net/http"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/mailvault/mailvault/domain/routing"
)

// addressJSON is the wire shape of an alias or catch-all. LocalPart is a
// pointer because null is meaningful here: it is the catch-all, not a
// missing value.
type addressJSON struct {
	ID           string    `json:"id"`
	DomainID     string    `json:"domain_id"`
	Domain       string    `json:"domain"`
	LocalPart    *string   `json:"local_part"`
	Destinations []string  `json:"destinations"`
	EndpointIDs  []string  `json:"endpoint_ids"`
	InboxID      *string   `json:"inbox_id"`
	Enabled      bool      `json:"enabled"`
	CreatedAt    time.Time `json:"created_at"`
	UpdatedAt    time.Time `json:"updated_at"`
}

func toAddressJSON(a routing.Address) addressJSON {
	// An address always has at least one sink, but rendering a nil slice as
	// null rather than [] would make clients special-case a state the API
	// never actually reaches.
	dests := a.Destinations
	if dests == nil {
		dests = []string{}
	}
	endpointIDs := a.EndpointIDs
	if endpointIDs == nil {
		endpointIDs = []string{}
	}
	return addressJSON{
		ID:           a.ID,
		DomainID:     a.DomainID,
		Domain:       a.Domain,
		LocalPart:    a.LocalPart,
		Destinations: dests,
		EndpointIDs:  endpointIDs,
		InboxID:      a.InboxID,
		Enabled:      a.Enabled,
		CreatedAt:    a.CreatedAt,
		UpdatedAt:    a.UpdatedAt,
	}
}

type addAddressRequest struct {
	DomainID     string   `json:"domain_id"`
	LocalPart    *string  `json:"local_part"`
	Destinations []string `json:"destinations"`
	EndpointIDs  []string `json:"endpoint_ids"`
	InboxID      *string  `json:"inbox_id"`
}

type updateAddressRequest struct {
	Destinations []string `json:"destinations"`
	EndpointIDs  []string `json:"endpoint_ids"`
	InboxID      *string  `json:"inbox_id"`
	// Enabled is a pointer so an omitted field is distinguishable from an
	// explicit false. PUT replaces the whole alias, so a plain bool would
	// decode a body that never mentioned enabled to false and silently
	// disable an alias whose destinations the caller only meant to edit —
	// mail would stop arriving and the response would say 200.
	Enabled *bool `json:"enabled"`
}

// listAddresses returns the caller's addresses, optionally narrowed to one
// domain with ?domain=<id>. An absent or empty parameter passes nil, which
// is what the use case reads as "every domain".
func (h *handler) listAddresses(w http.ResponseWriter, r *http.Request) {
	user, ok := h.user(w, r)
	if !ok {
		return
	}

	var domainID *string
	if v := r.URL.Query().Get("domain"); v != "" {
		domainID = &v
	}

	addrs, err := h.routing.ListAddresses(r.Context(), user.ID, domainID)
	if err != nil {
		h.fail(w, r, err)
		return
	}

	out := make([]addressJSON, 0, len(addrs))
	for _, a := range addrs {
		out = append(out, toAddressJSON(a))
	}
	writeJSON(w, http.StatusOK, out)
}

// addAddress creates an alias, or a catch-all when local_part is null. A
// catch-all delivers to endpoints and inboxes only (routing.ErrCatchAllDestinations).
func (h *handler) addAddress(w http.ResponseWriter, r *http.Request) {
	user, ok := h.user(w, r)
	if !ok {
		return
	}

	var req addAddressRequest
	if !h.decode(w, r, &req) {
		return
	}

	a, err := h.routing.AddAddress(r.Context(), user.ID, req.DomainID, req.LocalPart, req.Destinations, req.EndpointIDs, req.InboxID)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusCreated, toAddressJSON(a))
}

func (h *handler) getAddress(w http.ResponseWriter, r *http.Request) {
	user, ok := h.user(w, r)
	if !ok {
		return
	}

	a, err := h.routing.GetAddress(r.Context(), user.ID, chi.URLParam(r, "id"))
	if err != nil {
		h.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, toAddressJSON(a))
}

// updateAddress replaces the destination list, endpoint attachments, inbox and
// enabled flag wholesale. The local part is not editable: changing it would
// silently repoint an address other people already send mail to.
//
// enabled is required — see updateAddressRequest. destinations, endpoint_ids
// and inbox_id are each optional, but not all empty: an address must
// deliver somewhere (routing.ErrNoSinks).
func (h *handler) updateAddress(w http.ResponseWriter, r *http.Request) {
	user, ok := h.user(w, r)
	if !ok {
		return
	}

	var req updateAddressRequest
	if !h.decode(w, r, &req) {
		return
	}
	if req.Enabled == nil {
		writeError(w, http.StatusBadRequest, codeValidation, "enabled is required")
		return
	}

	a, err := h.routing.UpdateAddress(r.Context(), user.ID, chi.URLParam(r, "id"), req.Destinations, req.EndpointIDs, req.InboxID, *req.Enabled)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, toAddressJSON(a))
}

func (h *handler) deleteAddress(w http.ResponseWriter, r *http.Request) {
	user, ok := h.user(w, r)
	if !ok {
		return
	}

	if err := h.routing.DeleteAddress(r.Context(), user.ID, chi.URLParam(r, "id")); err != nil {
		h.fail(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
