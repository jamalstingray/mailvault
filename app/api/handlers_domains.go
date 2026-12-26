package api

import (
	"errors"
	"net/http"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/mailvault/mailvault/domain/routing"
)

// dnsJSON is the record the owner has to publish. It is derived, not stored:
// routing.TXTName and routing.TXTValue are the same two functions
// VerifyDomain checks against, so the instructions can never drift from what
// verification actually looks for.
type dnsJSON struct {
	TXTName  string `json:"txt_name"`
	TXTValue string `json:"txt_value"`

	// MXHost is where this deployment receives mail, so a client can tell the
	// owner what MX record to publish. Empty when the deployment has not
	// declared one — see Config.MXHost for why a guess would be worse.
	MXHost string `json:"mx_host"`
}

// domainJSON is the wire shape of a claimed domain. The verification token
// appears only inside dns.txt_value, where it is a value the user is being
// asked to publish anyway.
type domainJSON struct {
	ID         string     `json:"id"`
	Domain     string     `json:"domain"`
	Status     string     `json:"status"`
	VerifiedAt *time.Time `json:"verified_at"`
	// TXTMissingSince is set on a verified domain whose TXT record the
	// server has stopped finding. It is a warning, not a penalty: the
	// domain stays verified unless another account then proves its own
	// record, which is what ContestedUntil reports.
	TXTMissingSince *time.Time `json:"txt_missing_since"`
	// ContestedUntil is set while another account's record is published
	// and this one's is not. No mail is delivered for the domain until the
	// record is back, and from this time on the domain goes to the other
	// account if it is still missing.
	ContestedUntil *time.Time `json:"contested_until"`
	CreatedAt      time.Time  `json:"created_at"`
	DNS            dnsJSON    `json:"dns"`
}

func toDomainJSON(d routing.Domain, mxHost string) domainJSON {
	return domainJSON{
		ID:              d.ID,
		Domain:          d.Name,
		Status:          d.Status,
		VerifiedAt:      d.VerifiedAt,
		TXTMissingSince: d.TXTMissingSince,
		ContestedUntil:  d.ContestedUntil,
		CreatedAt:       d.CreatedAt,
		DNS: dnsJSON{
			TXTName:  routing.TXTName(d.Name),
			TXTValue: routing.TXTValue(d.VerificationToken),
			MXHost:   mxHost,
		},
	}
}

type addDomainRequest struct {
	Domain string `json:"domain"`
}

func (h *handler) listDomains(w http.ResponseWriter, r *http.Request) {
	user, ok := h.user(w, r)
	if !ok {
		return
	}

	domains, err := h.routing.ListDomains(r.Context(), user.ID)
	if err != nil {
		h.fail(w, r, err)
		return
	}

	out := make([]domainJSON, 0, len(domains))
	for _, d := range domains {
		out = append(out, toDomainJSON(d, h.mxHost))
	}
	writeJSON(w, http.StatusOK, out)
}

// addDomain claims a domain and returns the DNS record proving it.
func (h *handler) addDomain(w http.ResponseWriter, r *http.Request) {
	user, ok := h.user(w, r)
	if !ok {
		return
	}

	var req addDomainRequest
	if !h.decode(w, r, &req) {
		return
	}

	d, err := h.routing.AddDomain(r.Context(), user.ID, req.Domain)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusCreated, toDomainJSON(d, h.mxHost))
}

func (h *handler) getDomain(w http.ResponseWriter, r *http.Request) {
	user, ok := h.user(w, r)
	if !ok {
		return
	}

	d, err := h.routing.GetDomain(r.Context(), user.ID, chi.URLParam(r, "id"))
	if err != nil {
		h.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, toDomainJSON(d, h.mxHost))
}

func (h *handler) deleteDomain(w http.ResponseWriter, r *http.Request) {
	user, ok := h.user(w, r)
	if !ok {
		return
	}

	if err := h.routing.DeleteDomain(r.Context(), user.ID, chi.URLParam(r, "id")); err != nil {
		h.fail(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// verifyDomain re-checks the TXT record. A failed check (422) and an
// unreachable resolver (503) are deliberately different statuses: only the
// first says anything about the domain.
func (h *handler) verifyDomain(w http.ResponseWriter, r *http.Request) {
	user, ok := h.user(w, r)
	if !ok {
		return
	}

	d, err := h.routing.VerifyDomain(r.Context(), user.ID, chi.URLParam(r, "id"))
	if err != nil {
		// routing.ErrDomainTaken means two different things depending on
		// which call produced it, and this is the only route where it is not
		// "you already added this domain": here the TXT record matched but
		// another account already holds the one verified claim on the name.
		// mapError's generic wording would send the caller hunting for a
		// duplicate of their own that does not exist, so this route says what
		// actually happened. The status and stable code are unchanged — only
		// the human-readable message differs.
		if errors.Is(err, routing.ErrDomainTaken) {
			writeError(w, http.StatusConflict, codeConflict,
				"another account has already verified this domain")
			return
		}
		h.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, toDomainJSON(d, h.mxHost))
}
