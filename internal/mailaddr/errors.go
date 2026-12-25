// Package mailaddr normalises email addresses the one way the whole server
// agrees on. An alias is stored with these functions and looked up at RCPT TO
// with the same functions; any drift between the two makes a mailbox
// unreachable under one spelling with no visible error.
package mailaddr

import "errors"

var (
	ErrEmptyDomain    = errors.New("mailaddr: domain must not be empty")
	ErrInvalidDomain  = errors.New("mailaddr: invalid domain")
	ErrEmptyLocalPart = errors.New("mailaddr: local part must not be empty")
	// ErrInvalidLocalPart: the local part is not text. See NormalizeLocalPart.
	ErrInvalidLocalPart = errors.New("mailaddr: invalid local part")
	ErrInvalidAddress   = errors.New("mailaddr: invalid address")
)
