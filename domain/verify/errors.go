package verify

// This file is reserved for domain/verify's sentinel errors, following this
// repo's one-errors.go-per-domain-package convention.
//
// None exist yet. Every check this task's contract enables (Tasks 4-9)
// reports its outcome as a Status carried inside a Result, not a returned
// error — see Result and the Check* signatures in types.go, and property 4
// of Task 9 ("Verify never returns an error"). A DNS lookup failure becomes
// StatusTempError, not an error value, precisely so a resolver outage can
// never turn into a delivery failure. Sentinels belong here only if a future
// task finds a case that genuinely cannot be expressed as a Status.
