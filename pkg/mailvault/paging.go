package mailvault

import (
	"context"
	"fmt"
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
// page after it, empty on the last. id is what tells one item from another,
// and what names the items in an error.
//
// The result is the whole list or an error, never part of it.
//
// The loop ends when the server says the list has, and a server that is
// not moving through its list would never say so. There is no count of
// pages at which this gives up, because no count tells a broken listing
// from a large account. What is checked is what a listing promises: every
// page starts at a place not read before, and brings items not listed
// before. A cursor that comes round again, after one page or after ten,
// and an item that comes a second time are each the end of the reading,
// so what a broken or replaced server can make this client hold is bounded
// by what it can invent. Past that, the caller's context is the limit, and
// it is looked at before every page.
func everyPage[T any](ctx context.Context, what string, id func(T) string, page func(cursor string) (items []T, next string, err error)) ([]T, error) {
	var all []T
	cursors := map[string]struct{}{}
	listed := map[string]struct{}{}
	cursor := ""
	for {
		if err := ctx.Err(); err != nil {
			return nil, fmt.Errorf("listing %s: %w", what, err)
		}
		cursors[cursor] = struct{}{}

		items, next, err := page(cursor)
		if err != nil {
			return nil, err
		}
		for _, item := range items {
			if _, again := listed[id(item)]; again {
				return nil, errListingStalled(what, "a page brought "+what+" that an earlier page had already brought")
			}
			listed[id(item)] = struct{}{}
		}
		all = append(all, items...)
		if next == "" {
			return all, nil
		}
		if len(items) == 0 {
			return nil, errListingStalled(what, "a page that is not the last brought no "+what)
		}
		if _, again := cursors[next]; again {
			return nil, errListingStalled(what, "a page led back to one already read")
		}
		cursor = next
	}
}

// errListingStalled is a listing whose server said there is another page
// and then did not move on through the list. The reading stops there, for
// the same reason one response is capped: what a broken or replaced server
// can make this client do is bounded.
func errListingStalled(what, how string) error {
	return &Error{
		StatusCode: http.StatusOK,
		Code:       CodeInternal,
		Message:    "the server's listing of " + what + " does not advance: " + how,
	}
}
