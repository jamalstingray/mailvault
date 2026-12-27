package listing

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
)

type item struct {
	name string
	at   Position
}

func place(i item) Position { return i.at }

func names(items []item) []string {
	out := make([]string, len(items))
	for i, it := range items {
		out[i] = it.name
	}
	return out
}

func TestPosition_BeforeOrdersByTimeAndThenByID(t *testing.T) {
	noon := time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)
	early := Position{CreatedAt: noon, ID: "b"}

	assert.True(t, early.Before(Position{CreatedAt: noon.Add(time.Microsecond), ID: "a"}), "an earlier time, whatever the ids")
	assert.True(t, early.Before(Position{CreatedAt: noon, ID: "c"}), "the same time, a lower id")
	assert.False(t, early.Before(Position{CreatedAt: noon, ID: "a"}))
	assert.False(t, early.Before(early), "a place is not before itself")
	// The same instant written in another zone is the same instant.
	assert.True(t, early.Before(Position{CreatedAt: noon.In(time.FixedZone("", -3*3600)), ID: "c"}))
}

func TestPage_IsWhatLiesPastAPlaceInOrderUpToTheLimit(t *testing.T) {
	noon := time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)
	at := func(seconds int, id string) Position {
		return Position{CreatedAt: noon.Add(time.Duration(seconds) * time.Second), ID: id}
	}
	// Out of order, with two items in the same instant.
	items := []item{{"d", at(2, "1")}, {"b", at(1, "1")}, {"a", at(0, "9")}, {"c", at(1, "2")}}
	given := append([]item(nil), items...)

	assert.Equal(t, []string{"a", "b", "c", "d"}, names(Page(items, place, nil, 10)))
	assert.Equal(t, []string{"a", "b"}, names(Page(items, place, nil, 2)))

	after := at(1, "1") // the place of b
	assert.Equal(t, []string{"c", "d"}, names(Page(items, place, &after, 10)), "past a place, not from it")
	gone := at(1, "15") // between b and c, where no item is
	assert.Equal(t, []string{"c"}, names(Page(items, place, &gone, 1)), "the item a place was taken from need not exist")
	last := at(2, "1")
	assert.Empty(t, Page(items, place, &last, 10))

	assert.Empty(t, Page(items, place, nil, 0))
	assert.Empty(t, Page(items, place, nil, -1))
	assert.Equal(t, given, items, "the items given are left as they were")
}
