// Package mailvault is a client for the MailVault management API: accounts
// and API keys, the domains a user has claimed, the addresses that forward
// mail on those domains, and the inboxes that store it encrypted.
//
// The types here mirror the API's wire shapes field for field, so a caller
// that re-encodes them produces the same JSON the server sent. Errors from
// every method are *Error, carrying the API's stable error code.
//
// A client is built with New from the server's URL, which should be https:
// the API key is a bearer credential and goes out with every request. New
// refuses plain http to any host but this machine; see WithInsecureHTTP for
// the one case in which to lift that.
package mailvault

import "time"

// Domain verification statuses, mirroring the server's.
const (
	StatusPending  = "pending"
	StatusVerified = "verified"
	StatusFailed   = "failed"
)

// User is an account holder.
type User struct {
	ID        string    `json:"id"`
	Email     string    `json:"email"`
	CreatedAt time.Time `json:"created_at"`
}

// APIKey is one of a user's bearer credentials.
type APIKey struct {
	ID        string    `json:"id"`
	Name      string    `json:"name"`
	CreatedAt time.Time `json:"created_at"`
	// LastUsedAt is nil for a key never used. The server keeps it to the
	// minute, so it can be up to a minute behind the key's latest request.
	LastUsedAt *time.Time `json:"last_used_at"`

	// Key is the plaintext credential. The API populates it on exactly two
	// responses — registration and key creation — and never again, so a
	// caller that does not store it at that moment cannot recover it.
	Key string `json:"api_key,omitempty"`
}

// DNS is what the domain's owner has to publish: the TXT record proving
// ownership, and the MX record that makes mail actually arrive.
type DNS struct {
	TXTName  string `json:"txt_name"`
	TXTValue string `json:"txt_value"`

	// MXHost is the hostname this deployment receives mail on. It is empty
	// when the server has not declared one, in which case a client should say
	// nothing about the MX rather than invent a target — a wrong MX record
	// silently black-holes the domain's mail.
	MXHost string `json:"mx_host"`
}

// Domain is a domain a user has claimed.
type Domain struct {
	ID         string     `json:"id"`
	Domain     string     `json:"domain"`
	Status     string     `json:"status"`
	VerifiedAt *time.Time `json:"verified_at"`
	CreatedAt  time.Time  `json:"created_at"`
	DNS        DNS        `json:"dns"`
}

// Address is one alias or catch-all, forwarding to one or more destinations.
type Address struct {
	ID       string `json:"id"`
	DomainID string `json:"domain_id"`
	Domain   string `json:"domain"`

	// LocalPart is nil for a catch-all: null is meaningful here, not a
	// missing value.
	LocalPart    *string  `json:"local_part"`
	Destinations []string `json:"destinations"`
	EndpointIDs  []string `json:"endpoint_ids"`
	InboxID      *string  `json:"inbox_id"`
	Enabled      bool     `json:"enabled"`
	// Version counts edits to the address. Pass it to UpdateAddress with
	// IfAddressVersion.
	Version   int64     `json:"version"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}
