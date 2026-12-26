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

// IDNA reads three more characters as the dot between labels and turns each
// into ".". They are held to the rules of "." itself: one at the very end is
// the root dot and is dropped, and an empty label is refused. Otherwise
// "example.com。" comes out as "example.com.", a second spelling of
// "example.com" that is stored but never matched.
func TestNormalizeDomainHoldsEveryFullStopToTheRulesOfTheDot(t *testing.T) {
	for _, stop := range []string{"\u3002", "\uff0e", "\uff61"} {
		for _, in := range []string{"example.com" + stop, "example" + stop + "com", "Example" + stop + "COM" + stop} {
			got, err := NormalizeDomain(in)
			require.NoError(t, err, in)
			assert.Equal(t, "example.com", got, in)
		}
		for _, in := range []string{
			"example" + stop + stop + "com",
			"example." + stop + "com",
			stop + "example.com",
			"example.com" + stop + ".",
			"example.com." + stop,
			"example.com" + stop + stop,
		} {
			got, err := NormalizeDomain(in)
			assert.ErrorIs(t, err, ErrInvalidDomain, in)
			assert.Empty(t, got, in)
		}
		got, err := NormalizeDomain(stop)
		assert.ErrorIs(t, err, ErrEmptyDomain, stop)
		assert.Empty(t, got, stop)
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

// A local part is stored and looked up as text. A NUL, or bytes that are
// not UTF-8, cannot be either: the database refuses them, and a lookup that
// fails that way looks like the server breaking rather than like an address
// that does not exist. They are refused here, where every address passes.
func TestNormalizeLocalPartRejectsWhatCannotBeStoredAsText(t *testing.T) {
	for name, in := range map[string]string{
		"a NUL":                    "\x00",
		"a NUL inside":             "hel\x00lo",
		"a byte that is not UTF-8": "hel\xfflo",
		"a truncated sequence":     "hello\xc3",
	} {
		_, err := NormalizeLocalPart(in)
		assert.ErrorIs(t, err, ErrInvalidLocalPart, name)

		_, _, err = Split(in + "@example.com")
		assert.ErrorIs(t, err, ErrInvalidAddress, "Split: %s", name)
		_, err = Normalize(in + "@example.com")
		assert.ErrorIs(t, err, ErrInvalidAddress, "Normalize: %s", name)
	}

	// Text that is merely unusual is still a local part.
	for _, in := range []string{"josé", "用户", "o'brien+tag", "tab\there"} {
		_, err := NormalizeLocalPart(in)
		assert.NoError(t, err, in)
	}
}
