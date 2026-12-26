package mailaddr

import (
	"strings"
	"testing"
	"unicode/utf8"
)

// The fuzz targets below hold normalisation to what its callers rely on.
// An address is stored, looked up and turned into a key under its
// normalised spelling, by a client and a server that each normalise on
// their own, sometimes more than once. So a normalised value must be final:
// normalising it again gives the same value, and never an error.
//
// Run one for longer than the seeds with, for example:
//
//	go test ./internal/mailaddr -run '^$' -fuzz FuzzNormalizeDomain -fuzztime 1m

func FuzzNormalizeDomain(f *testing.F) {
	for _, seed := range []string{
		"example.com", "Example.COM.", " example.com ", "münchen.example",
		"xn--mnchen-3ya.example", "example.com..", ".example.com", "a..b",
		"example.com。", "ｅｘａｍｐｌｅ.com", "a\x00b.com", "\xff.com", "", ".",
	} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, in string) {
		got, err := NormalizeDomain(in)
		if err != nil {
			return
		}
		if got == "" || strings.HasPrefix(got, ".") || strings.HasSuffix(got, ".") || strings.Contains(got, "..") {
			t.Fatalf("NormalizeDomain(%q) = %q, which has an empty label", in, got)
		}
		for i := 0; i < len(got); i++ {
			if c := got[i]; c >= utf8.RuneSelf || c <= ' ' || (c >= 'A' && c <= 'Z') {
				t.Fatalf("NormalizeDomain(%q) = %q, which is not lower-case ASCII without spaces", in, got)
			}
		}
		// Every dot in the result was a dot in the input: none was made
		// from another character.
		if strings.Count(got, ".") > strings.Count(in, ".") {
			t.Fatalf("NormalizeDomain(%q) = %q, which has a dot the input did not", in, got)
		}
		again, err := NormalizeDomain(got)
		if err != nil {
			t.Fatalf("NormalizeDomain(%q) = %q, which it then refuses: %v", in, got, err)
		}
		if again != got {
			t.Fatalf("NormalizeDomain(%q) = %q, and normalising that gives %q", in, got, again)
		}
	})
}

func FuzzNormalizeLocalPart(f *testing.F) {
	for _, seed := range []string{
		"hello", " Hello ", "josé", "用户", "o'brien+tag", "tab\there", "a\x00b",
		"\xff", "İ", "ǅ", "ẞ", "Σ", "", "   ", "a@b", "\u00a0a\u00a0", "\u0085",
	} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, in string) {
		got, err := NormalizeLocalPart(in)
		if err != nil {
			return
		}
		if got == "" || !utf8.ValidString(got) || strings.ContainsRune(got, 0) {
			t.Fatalf("NormalizeLocalPart(%q) = %q, which cannot be stored as text", in, got)
		}
		again, err := NormalizeLocalPart(got)
		if err != nil {
			t.Fatalf("NormalizeLocalPart(%q) = %q, which it then refuses: %v", in, got, err)
		}
		if again != got {
			t.Fatalf("NormalizeLocalPart(%q) = %q, and normalising that gives %q", in, got, again)
		}
	})
}

func FuzzNormalize(f *testing.F) {
	for _, seed := range []string{
		"hello@example.com", " Hello@Example.COM. ", `"a@b"@example.com`,
		"a@b@c.example", "josé@münchen.example", "user@", "@example.com",
		"user", "", "a @example.com", "a@ example.com", "a\x00@example.com",
		"a@example.com。", "a\u00a0@example.com",
	} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, in string) {
		got, err := Normalize(in)
		domain, localPart, splitErr := Split(in)
		if (err == nil) != (splitErr == nil) {
			t.Fatalf("Normalize(%q) says %v and Split says %v", in, err, splitErr)
		}
		if err != nil {
			return
		}
		if got != localPart+"@"+domain {
			t.Fatalf("Normalize(%q) = %q, but Split gives %q and %q", in, got, localPart, domain)
		}
		// The address must come apart again at the same place, or it would
		// be stored under one domain and looked up under another.
		againDomain, againLocalPart, err := Split(got)
		if err != nil {
			t.Fatalf("Normalize(%q) = %q, which Split then refuses: %v", in, got, err)
		}
		if againDomain != domain || againLocalPart != localPart {
			t.Fatalf("Normalize(%q) = %q, which splits into %q and %q, not %q and %q",
				in, got, againLocalPart, againDomain, localPart, domain)
		}
	})
}
