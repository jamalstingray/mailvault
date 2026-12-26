package mailaddr

import (
	"fmt"
	"strings"
	"unicode/utf8"

	"golang.org/x/net/idna"
)

// NormalizeDomain lowercases, trims, strips any trailing root dot, and converts
// the domain to IDNA/punycode ASCII. Derivation depends on both client and
// server agreeing on this exact form.
func NormalizeDomain(domain string) (string, error) {
	// Lowercase before the IDNA pass. idna.Lookup case-folds on its own, but
	// doing it explicitly keeps normalisation deterministic and independent of
	// the profile's behaviour, which matters because the result feeds key
	// derivation.
	d := strings.ToLower(strings.TrimSpace(domain))

	// The IDNA pass comes before any look at the dots, because it makes
	// dots: it reads "。", "．" and "｡" as the dot between labels and turns
	// each into ".". Checking the labels first let "example.com。" out as
	// "example.com.". The pass itself leaves empty labels and a root dot as
	// they are.
	ascii, err := idna.Lookup.ToASCII(d)
	if err != nil {
		return "", fmt.Errorf("normalising domain %q: %w", domain, err)
	}

	// A domain is written with "." and nothing else. If the pass came back
	// with more dots than it was given, one of them was made from another
	// character, and the name is refused like any other that holds a
	// character a domain cannot: what was typed is not what would be stored.
	if strings.Count(ascii, ".") != strings.Count(d, ".") {
		return "", fmt.Errorf("%w: %q separates labels with a character other than \".\"", ErrInvalidDomain, domain)
	}
	ascii = strings.TrimSuffix(ascii, ".")
	if ascii == "" {
		return "", ErrEmptyDomain
	}

	// Reject empty labels. One trailing root dot was already stripped above, so
	// any remaining leading dot, trailing dot, or ".." means a malformed name.
	// Erroring here is deliberate: silently normalising "example.com.." to
	// "example.com." would derive a DIFFERENT key than "example.com", giving the
	// user a mailbox they could never re-derive from the canonical spelling.
	if strings.HasPrefix(ascii, ".") || strings.HasSuffix(ascii, ".") || strings.Contains(ascii, "..") {
		return "", fmt.Errorf("%w: %q contains an empty label", ErrInvalidDomain, domain)
	}
	return ascii, nil
}

// NormalizeLocalPart lowercases and trims the local part. RFC 5321 permits
// case-sensitive local parts, but treating them case-insensitively matches
// universal practice and prevents two spellings of one mailbox deriving two
// different keys.
//
// A local part that holds a NUL, or bytes that are not UTF-8, is refused
// with ErrInvalidLocalPart. Neither can be stored or looked up as text, so
// letting one through turns "no such address" into a database error
// wherever it lands. The check comes before lowercasing, which would
// quietly replace bytes that are not UTF-8 instead of refusing them.
func NormalizeLocalPart(localPart string) (string, error) {
	if !utf8.ValidString(localPart) || strings.ContainsRune(localPart, 0) {
		return "", ErrInvalidLocalPart
	}
	lp := strings.ToLower(strings.TrimSpace(localPart))
	if lp == "" {
		return "", ErrEmptyLocalPart
	}
	return lp, nil
}

// Split parses and normalises an SMTP mailbox into its normalised domain
// and local part.
//
// It normalises with exactly the functions that derive keys — NormalizeDomain
// and NormalizeLocalPart. Using anything else here would let an address be
// created under one spelling and become unreachable under another, which is
// a silently unfindable mailbox rather than a visible error.
func Split(addr string) (domain, localPart string, err error) {
	addr = strings.TrimSpace(addr)

	// RFC 5321 permits '@' inside a quoted local part, so the separator is the
	// LAST '@', not the first.
	at := strings.LastIndex(addr, "@")
	if at <= 0 || at == len(addr)-1 {
		return "", "", fmt.Errorf("%w: %q", ErrInvalidAddress, addr)
	}

	localPart, err = NormalizeLocalPart(addr[:at])
	if err != nil {
		return "", "", fmt.Errorf("%w: %v", ErrInvalidAddress, err)
	}
	domain, err = NormalizeDomain(addr[at+1:])
	if err != nil {
		return "", "", fmt.Errorf("%w: %v", ErrInvalidAddress, err)
	}
	return domain, localPart, nil
}

// Normalize returns localPart@domain with both halves normalised.
func Normalize(addr string) (string, error) {
	domain, localPart, err := Split(addr)
	if err != nil {
		return "", err
	}
	return localPart + "@" + domain, nil
}
