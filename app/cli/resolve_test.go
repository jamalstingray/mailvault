package cli

import (
	"testing"

	"github.com/mailvault/mailvault/pkg/mailvault"
	"github.com/stretchr/testify/assert"
)

func TestIsUUID(t *testing.T) {
	tests := []struct {
		in   string
		want bool
	}{
		{"11111111-1111-1111-1111-111111111111", true},
		{"AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE", true},
		{"example.com", false},
		{"hi@example.com", false},
		{"@example.com", false},
		{"", false},
		{"11111111-1111-1111-1111-11111111111", false},   // one short
		{"11111111-1111-1111-1111-1111111111111", false}, // one long
		{"11111111111111111111111111111111", false},      // no hyphens
		{"11111111-1111-1111-1111-11111111111g", false},  // not hex
		{"1111111-11111-1111-1111-111111111111", false},  // hyphens misplaced
	}
	for _, tt := range tests {
		t.Run(tt.in, func(t *testing.T) {
			assert.Equal(t, tt.want, isUUID(tt.in))
		})
	}
}

func TestFormatAddress(t *testing.T) {
	local := "hi"
	assert.Equal(t, "hi@example.com", formatAddress(mailvault.Address{Domain: "example.com", LocalPart: &local}))
	assert.Equal(t, "@example.com", formatAddress(mailvault.Address{Domain: "example.com"}),
		"a catch-all renders as @domain, the same spelling the command accepts")
}
