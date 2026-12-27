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

	"github.com/mailvault/mailvault/internal/listing"
)

// What the listings of domains, addresses, endpoints and API keys share: how
// a page is asked for, how much one holds, and how the next one is named.

const (
	// maxPageLimit is the most items one response lists, whatever ?limit=
	// asks for.
	maxPageLimit = 1000

	// maxPageBytes is the most a listing weighs. A count does not bound it:
	// an address carries up to routing.MaxDestinations destinations of no
	// fixed length, so a full page of large ones would run to megabytes. It
	// is half of what this repository's own client accepts in one response
	// (maxResponseBytes in pkg/mailvault), and far above a full page of
	// ordinary items.
	maxPageBytes = 512 << 10

	// nextCursorHeader carries the ?cursor= of the next page. It is absent
	// from the last one.
	nextCursorHeader = "Next-Cursor"
)

// pageQuery reads ?limit= and ?cursor=: how many items the page may hold and
// the place it starts after, nil for the beginning. problem, when not empty,
// is what to tell the caller is wrong with them.
func pageQuery(query url.Values) (limit int, after *listing.Position, problem string) {
	n, ok := queryInt(query, "limit", maxPageLimit, 1)
	if !ok {
		return 0, nil, "limit must be a whole number of 1 or more"
	}
	limit = int(min(n, maxPageLimit))

	if v := query.Get("cursor"); v != "" {
		at, ok := decodeCursor(v)
		if !ok {
			return 0, nil, "cursor is not one this API returned"
		}
		after = &at
	}
	return limit, after, ""
}

// pageOf turns what was read into the page to send: at most limit items, and
// no more of them than fit in maxPageBytes. wire gives the JSON shape of an
// item and place where it sits in the listing. next is the place of the last
// item on the page when any were left off, which is where the next page
// starts; nil when this is the last.
//
// The first item always goes on the page, whatever it weighs, so that a
// page never fails to move the listing on. One item is bounded by the
// request body that created it (maxBodyBytes), which is well inside the
// budget.
func pageOf[T any](items []T, limit int, wire func(T) any, place func(T) listing.Position) (page []json.RawMessage, next *listing.Position, err error) {
	page = make([]json.RawMessage, 0, min(len(items), limit))
	size := len("[]\n")
	for _, item := range items {
		if len(page) == limit {
			break
		}
		raw, err := json.Marshal(wire(item))
		if err != nil {
			return nil, nil, fmt.Errorf("encoding %s for a listing: %w", place(item).ID, err)
		}
		size += len(raw) + len(",")
		if size > maxPageBytes && len(page) > 0 {
			break
		}
		page = append(page, raw)
	}
	if len(page) < len(items) {
		last := place(items[len(page)-1])
		next = &last
	}
	return page, next, nil
}

// writePage sends a page and, when it is not the last, where the next one
// starts.
//
// paged is whether the request asked for a page at all, with ?limit= or
// ?cursor=. A request with neither is the one every client made before
// pages existed, and it keeps that meaning: the whole list in one response.
// When the list does not fit in one it is refused, not cut short, because a
// client that never asked for a page does not look for a second one.
func writePage(w http.ResponseWriter, page []json.RawMessage, next *listing.Position, paged bool, what string) {
	if next != nil {
		if !paged {
			writeError(w, http.StatusBadRequest, codeValidation,
				"too many "+what+" for one response: read them a page at a time with limit, "+
					"then cursor from the Next-Cursor header")
			return
		}
		w.Header().Set(nextCursorHeader, encodeCursor(*next))
	}
	writeJSON(w, http.StatusOK, page)
}

// encodeCursor writes a place in a listing as a ?cursor= value: the creation
// time in microseconds, which is all the database keeps of it, a dot, and
// the id. base64 says only that the value is the API's to read, not the
// client's: it hides nothing, and nothing in it needs hiding, since a cursor
// only ever selects among the caller's own items.
func encodeCursor(p listing.Position) string {
	return base64.RawURLEncoding.EncodeToString(
		[]byte(strconv.FormatInt(p.CreatedAt.UnixMicro(), 10) + "." + p.ID))
}

// decodeCursor reads what encodeCursor wrote. Everything about a cursor is
// checked here, because past this point it is a timestamp and a uuid handed
// to the database, and one it could not read would come back as a failure
// of the server instead of the caller's mistake.
func decodeCursor(s string) (listing.Position, bool) {
	raw, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil {
		return listing.Position{}, false
	}
	micros, id, ok := strings.Cut(string(raw), ".")
	if !ok || !isCanonicalUUID(id) {
		return listing.Position{}, false
	}
	n, err := strconv.ParseInt(micros, 10, 64)
	if err != nil {
		return listing.Position{}, false
	}
	at := time.UnixMicro(n).UTC()
	// Any int64 is a time to Go, but not to a timestamptz column.
	if at.Year() < 1 || at.Year() > 9999 {
		return listing.Position{}, false
	}
	return listing.Position{CreatedAt: at, ID: id}, true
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
