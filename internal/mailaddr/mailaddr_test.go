package mailaddr

import (
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestNormalizeDomainLowercasesTrimsAndStripsRootDot(t *testing.T) {
	got, err := NormalizeDomain("  Example.COM. ")
	require.NoError(t, err)
	assert.Equal(t, "example.com", got)
}

func TestNormalizeDomainRejectsEmptyLabels(t *testing.T) {
	for _, in := range []string{".example.com", "example..com", "example.com.."} {
		_, err := NormalizeDomain(in)
		assert.ErrorIs(t, err, ErrInvalidDomain, in)
	}
}

// A single "." strips to the empty string after the one-trailing-root-dot
// rule, so it is rejected as blank input like any other — the same
// behaviour the key-derivation code this package was extracted from had,
// and which alias storage and RCPT lookup must keep agreeing on.
func TestNormalizeDomainRejectsEmpty(t *testing.T) {
	for _, in := range []string{"   ", "."} {
		_, err := NormalizeDomain(in)
		assert.ErrorIs(t, err, ErrEmptyDomain, in)
	}
}

func TestNormalizeDomainConvertsUnicodeToPunycode(t *testing.T) {
	got, err := NormalizeDomain("bücher.example")
	require.NoError(t, err)
	assert.Equal(t, "xn--bcher-kva.example", got)
}

func TestNormalizeLocalPartLowercasesAndTrims(t *testing.T) {
	got, err := NormalizeLocalPart("  Hello.World ")
	require.NoError(t, err)
	assert.Equal(t, "hello.world", got)
	_, err = NormalizeLocalPart("  ")
	assert.ErrorIs(t, err, ErrEmptyLocalPart)
}

func TestSplitUsesTheLastAtSign(t *testing.T) {
	d, lp, err := Split(`"a@b"@Example.com`)
	require.NoError(t, err)
	assert.Equal(t, "example.com", d)
	assert.Equal(t, `"a@b"`, lp)
}

func TestSplitRejectsMalformed(t *testing.T) {
	for _, in := range []string{"", "@example.com", "user@", "user", "user@exa..mple"} {
		_, _, err := Split(in)
		assert.True(t, errors.Is(err, ErrInvalidAddress), "%q: %v", in, err)
	}
}

func TestNormalizeReassemblesNormalisedParts(t *testing.T) {
	got, err := Normalize(" Me@Bücher.Example. ")
	require.NoError(t, err)
	assert.Equal(t, "me@xn--bcher-kva.example", got)
}
