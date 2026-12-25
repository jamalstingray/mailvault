package account

import "errors"

var (
	ErrInvalidEmail   = errors.New("account: invalid email")
	ErrEmailTaken     = errors.New("account: email already registered")
	ErrKeyNotFound    = errors.New("account: api key not found")
	ErrUnauthorized   = errors.New("account: unauthorized")
	ErrInvalidKeyName = errors.New("account: key name must be 1-100 characters, none of them a control character")
)
