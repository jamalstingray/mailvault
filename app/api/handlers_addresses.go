package api

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/mailvault/mailvault/domain/routing"
)

// addressJSON is the wire shape of an alias or catch-all. LocalPart is a
// pointer because null is meaningful here: it is the catch-all, not a
// missing value.
type addressJSON struct {
	ID           string   `json:"id"`
	DomainID     string   `json:"domain_id"`
	Domain       string   `json:"domain"`
	LocalPart    *string  `json:"local_part"`
	Destinations []string `json:"destinations"`
	EndpointIDs  []string `json:"endpoint_ids"`
	InboxID      *string  `json:"inbox_id"`
	Enabled      bool     `json:"enabled"`
	// Version counts edits. A client sends it back on PUT to have its edit
	// refused if someone else edited first.
	Version   int64     `json:"version"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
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
		Version:      a.Version,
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
	// Version is the other consequence of replacing everything: a client
	// that read the alias, changed one field and sends the rest back as it
	// read it undoes whatever was edited in between, such as putting back a
	// destination someone removed. Sending the version it read makes that
	// a 409 instead. It is optional, and omitted or zero means "replace
	// whatever is there", which is what this route did before the field
	// existed.
	Version int64 `json:"version"`
}

const (
	// maxAddressLimit is the most addresses one response lists, whatever
	// ?limit= asks for.
	maxAddressLimit = 1000

	// maxAddressPageBytes is the most a listing weighs. A count does not
	// bound it: an address carries up to routing.MaxDestinations
	// destinations of no fixed length, so a full page of large ones would
	// run to megabytes. It is half of what this repository's own client
	// accepts in one response (maxResponseBytes in pkg/mailvault), and far
	// above a full page of ordinary addresses.
	maxAddressPageBytes = 512 << 10

	// nextCursorHeader carries the ?cursor= of the next page. It is absent
	// from the last one.
	nextCursorHeader = "Next-Cursor"
)

// listAddresses returns the caller's addresses as a JSON array, oldest
// first.
//
// ?domain=<id>, ?local_part=<name> and ?catch_all=true|false narrow the
// list; together the first two name one alias, and the first and third one
// catch-all, which is how a client finds an address without reading a
// domain's whole list.
//
// ?limit=<n> asks for a page of at most n. A page ends at n addresses, at
// maxAddressLimit, or at maxAddressPageBytes, whichever comes first, and
// when more remain the Next-Cursor header holds the ?cursor= that continues
// from there. Without ?limit= or ?cursor= the request is the one every
// client made before pages existed, and it keeps that meaning: the whole
// list in one response. When the list no longer fits in one it is refused,
// not cut short, because a client that never asked for a page does not
// look for a second one.
func (h *handler) listAddresses(w http.ResponseWriter, r *http.Request) {
	user, ok := h.user(w, r)
	if !ok {
		return
	}

	// Not r.URL.Query(), which drops the pairs it cannot decode: a lost
	// filter would answer with addresses the caller did not ask about.
	query, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil {
		writeError(w, http.StatusBadRequest, codeValidation, "the query string is malformed")
		return
	}
	q, problem := addressQuery(query)
	if problem != "" {
		writeError(w, http.StatusBadRequest, codeValidation, problem)
		return
	}
	paged := query.Has("limit") || query.Has("cursor")

	// One more than the page holds: whether it comes back is whether there
	// is a next page, with no second query to count.
	limit := q.Limit
	q.Limit++
	addrs, err := h.routing.ListAddresses(r.Context(), user.ID, q)
	if err != nil {
		h.fail(w, r, err)
		return
	}

	page, next, err := addressPage(addrs, limit)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	if next != nil {
		if !paged {
			writeError(w, http.StatusBadRequest, codeValidation,
				"too many addresses for one response: read them a page at a time with limit, "+
					"then cursor from the Next-Cursor header")
			return
		}
		w.Header().Set(nextCursorHeader, encodeAddressCursor(*next))
	}
	writeJSON(w, http.StatusOK, page)
}

// addressQuery reads the query string of a listing. problem, when not
// empty, is what to tell the caller is wrong with it.
func addressQuery(query url.Values) (q routing.AddressQuery, problem string) {
	// An absent or empty ?domain= is every domain, as it has always been.
	if v := query.Get("domain"); v != "" {
		q.DomainID = &v
	}
	if query.Has("local_part") {
		v := query.Get("local_part")
		// Not every address, which is what dropping the filter would
		// answer: a client that sends an empty name has a bug to hear about.
		if v == "" {
			return q, "local_part must not be empty"
		}
		q.LocalPart = &v
	}
	switch v := query.Get("catch_all"); v {
	case "":
	case "true", "false":
		catchAll := v == "true"
		q.CatchAll = &catchAll
	default:
		return q, "catch_all must be true or false"
	}

	limit, ok := queryInt(query, "limit", maxAddressLimit, 1)
	if !ok {
		return q, "limit must be a whole number of 1 or more"
	}
	q.Limit = int(min(limit, maxAddressLimit))

	if v := query.Get("cursor"); v != "" {
		after, ok := decodeAddressCursor(v)
		if !ok {
			return q, "cursor is not one this API returned"
		}
		q.After = &after
	}
	return q, ""
}

// addressPage turns what was read into the page to send: at most limit
// addresses, and no more of them than fit in maxAddressPageBytes. next is
// the place of the last address on the page when any were left off, which
// is where the next page starts; nil when this is the last.
//
// The first address always goes on the page, whatever it weighs, so that a
// page never fails to move the listing on. One address is bounded by the
// request body that created it (maxBodyBytes), which is well inside the
// budget.
func addressPage(addrs []routing.Address, limit int) (page []json.RawMessage, next *routing.AddressPosition, err error) {
	page = make([]json.RawMessage, 0, min(len(addrs), limit))
	size := len("[]\n")
	for _, a := range addrs {
		if len(page) == limit {
			break
		}
		raw, err := json.Marshal(toAddressJSON(a))
		if err != nil {
			return nil, nil, fmt.Errorf("encoding address %s: %w", a.ID, err)
		}
		size += len(raw) + len(",")
		if size > maxAddressPageBytes && len(page) > 0 {
			break
		}
		page = append(page, raw)
	}
	if len(page) < len(addrs) {
		last := addrs[len(page)-1].Position()
		next = &last
	}
	return page, next, nil
}

// encodeAddressCursor writes a place in the listing as a ?cursor= value: the
// creation time in microseconds, which is all the database keeps of it, a
// dot, and the id. base64 says only that the value is the API's to read,
// not the client's: it hides nothing, and nothing in it needs hiding, since
// a cursor only ever selects among the caller's own addresses.
func encodeAddressCursor(p routing.AddressPosition) string {
	return base64.RawURLEncoding.EncodeToString(
		[]byte(strconv.FormatInt(p.CreatedAt.UnixMicro(), 10) + "." + p.ID))
}

// decodeAddressCursor reads what encodeAddressCursor wrote. Everything
// about a cursor is checked here, because past this point it is a timestamp
// and a uuid handed to the database, and one it could not read would come
// back as a failure of the server instead of the caller's mistake.
func decodeAddressCursor(s string) (routing.AddressPosition, bool) {
	raw, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil {
		return routing.AddressPosition{}, false
	}
	micros, id, ok := strings.Cut(string(raw), ".")
	if !ok || !isCanonicalUUID(id) {
		return routing.AddressPosition{}, false
	}
	n, err := strconv.ParseInt(micros, 10, 64)
	if err != nil {
		return routing.AddressPosition{}, false
	}
	at := time.UnixMicro(n).UTC()
	// Any int64 is a time to Go, but not to a timestamptz column.
	if at.Year() < 1 || at.Year() > 9999 {
		return routing.AddressPosition{}, false
	}
	return routing.AddressPosition{CreatedAt: at, ID: id}, true
}

// isCanonicalUUID reports whether s is a uuid the way the database prints
// one: 8-4-4-4-12 lowercase hex digits.
func isCanonicalUUID(s string) bool {
	if len(s) != 36 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch i {
		case 8, 13, 18, 23:
			if c != '-' {
				return false
			}
		default:
			if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
				return false
			}
		}
	}
	return true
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
	if req.Version < 0 {
		writeError(w, http.StatusBadRequest, codeValidation, "version must be the version of the address that was read")
		return
	}

	a, err := h.routing.UpdateAddress(r.Context(), user.ID, chi.URLParam(r, "id"), req.Destinations, req.EndpointIDs, req.InboxID, *req.Enabled, req.Version)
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
