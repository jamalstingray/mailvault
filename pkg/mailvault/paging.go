package mailvault

import (
	"net/http"
	"net/url"
	"strconv"
)

// What the listings of domains, addresses, endpoints and API keys share. The
// server lists each oldest first and a page at a time: a page is asked for
// by size, and the Next-Cursor header of the answer, when there is one, is
// the cursor that asks for the page after it.

// pageLimit is the page size asked for when the caller names none: the most
// the server gives. The server also ends a page early when the items on it
// are large, so a page is always within what do accepts in one response.
const pageLimit = 1000

// nextCursorHeader is where the server says a listing has another page.
const nextCursorHeader = "Next-Cursor"

// pageQuery is the query string that asks for one page: of at most limit
// items, pageLimit when limit is 0, starting after cursor when it is not
// empty.
//
// A page is always asked for by size. The request with no limit is the one
// from before pages existed, which the server answers with the whole list
// or, once that no longer fits in one response, refuses.
func pageQuery(limit int, cursor string) url.Values {
	if limit == 0 {
		limit = pageLimit
	}
	q := url.Values{"limit": []string{strconv.Itoa(limit)}}
	if cursor != "" {
		q.Set("cursor", cursor)
	}
	return q
}

// everyPage reads a listing from its first page to its last. page reads the
// one that starts at cursor, and returns its items and the cursor of the
// page after it, empty on the last. what names the items in an error.
//
// The result is the whole list or an error, never part of it.
func everyPage[T any](what string, page func(cursor string) (items []T, next string, err error)) ([]T, error) {
	var all []T
	cursor := ""
	for {
		items, next, err := page(cursor)
		if err != nil {
			return nil, err
		}
		all = append(all, items...)
		if next == "" {
			return all, nil
		}
		// The loop ends when the server says the list has. A server that
		// is not moving through it would never say so.
		if len(items) == 0 || next == cursor {
			return nil, errListingStalled(what)
		}
		cursor = next
	}
}

// errListingStalled is a listing whose server said there is another page
// and then did not move on to it. The reading stops there, for the same
// reason one response is capped: what a broken or replaced server can make
// this client do is bounded.
func errListingStalled(what string) error {
	return &Error{
		StatusCode: http.StatusOK,
		Code:       CodeInternal,
		Message:    "the server's listing of " + what + " does not advance: a page that is not the last brought no new " + what,
	}
}
