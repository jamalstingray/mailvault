package account

import "errors"

var (
	ErrInvalidEmail   = errors.New("account: invalid email")
	ErrEmailTaken     = errors.New("account: email already registered")
	ErrKeyNotFound    = errors.New("account: api key not found")
	ErrUnauthorized   = errors.New("account: unauthorized")
	ErrInvalidKeyName = errors.New("account: key name must be 1-100 characters, none of them a control character")
	// ErrUserNotFound is for whoever operates the server only. No route of
	// the API reports it: telling a caller which emails are registered is
	// what registration's own answer already has to be careful about.
	ErrUserNotFound = errors.New("account: no account with that email")
	// ErrLastKey refuses a revocation that would leave the account with no
	// key at all, and so with nobody able to sign in to it.
	ErrLastKey = errors.New("account: revoking the last key locks the account")
)
