package verify

// This file is reserved for domain/verify's sentinel errors, following this
// repo's one-errors.go-per-domain-package convention.
//
// None exist yet. Every check reports its outcome as a Status carried
// inside a Result, not a returned error — see Result and the Check*
// signatures in types.go — and Verify never returns an error. A DNS lookup
// failure becomes StatusTempError, not an error value, precisely so a
// resolver outage can never turn into a delivery failure. Sentinels belong
// here only for a case that genuinely cannot be expressed as a Status.
