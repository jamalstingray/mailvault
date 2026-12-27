// Package listing holds what the listings of this server share: an item's
// place in one. Domains, addresses, endpoints and API keys are all listed
// oldest first, and all resumed from the place of the last item read.
package listing

import (
	"slices"
	"time"
)

// Position is an item's place in a listing of its kind: when it was created
// and, between items created in the same instant, its id. The pair is unique
// and never changes, so a listing ordered by it can be read a page at a time
// while items are added and removed around the reader: an item that exists
// throughout is seen once.
type Position struct {
	CreatedAt time.Time
	ID        string
}

// Before reports whether p comes earlier in a listing than q.
func (p Position) Before(q Position) bool {
	if !p.CreatedAt.Equal(q.CreatedAt) {
		return p.CreatedAt.Before(q.CreatedAt)
	}
	return p.ID < q.ID
}

// Page returns the items that lie past after, in listing order, and at most
// limit of them: what a database does with WHERE, ORDER BY and LIMIT, for a
// store that keeps its items in memory. A nil after starts at the beginning.
// items is not modified.
func Page[T any](items []T, place func(T) Position, after *Position, limit int) []T {
	page := make([]T, 0, len(items))
	for _, item := range items {
		if after == nil || after.Before(place(item)) {
			page = append(page, item)
		}
	}
	slices.SortFunc(page, func(a, b T) int {
		switch pa, pb := place(a), place(b); {
		case pa.Before(pb):
			return -1
		case pb.Before(pa):
			return 1
		}
		return 0
	})
	return page[:min(len(page), max(limit, 0))]
}
