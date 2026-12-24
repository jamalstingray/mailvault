package verify

import (
	"context"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

// Fixtures under testdata/ are generated (not signed at test time) by
// domain/verify/testdata/generate — see that file's doc comment for how to
// regenerate them. They exercise the real go-msgauth verifier against bytes
// it did not just produce for itself in this test process.
const (
	dkimTestKeyPath = "testdata/dkim_test_key_DO_NOT_USE_IN_PRODUCTION.pem"

	dkimAlphaDomain = "alpha.dkimtest.mailvault.invalid"
	dkimBetaDomain  = "beta.dkimtest.mailvault.invalid"
	dkimSelector    = "sel"
)

// dkimTestPublicKeyTXT derives the DKIM public-key TXT record content from
// the committed test private key. This is not "signing at test time" — the
// public key isn't secret, and the interesting bytes (the fixtures'
// signatures) were fixed when testdata/generate ran. Deriving it here rather
// than committing a second pubkey-only file keeps the key and its DNS record
// from being able to drift apart.
func dkimTestPublicKeyTXT(t *testing.T) string {
	t.Helper()
	data, err := os.ReadFile(dkimTestKeyPath)
	if err != nil {
		t.Fatalf("reading %s: %v", dkimTestKeyPath, err)
	}
	block, _ := pem.Decode(data)
	if block == nil {
		t.Fatalf("%s: no PEM block found", dkimTestKeyPath)
	}
	key, err := x509.ParsePKCS1PrivateKey(block.Bytes)
	if err != nil {
		t.Fatalf("%s: parsing private key: %v", dkimTestKeyPath, err)
	}
	pub, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		t.Fatalf("marshaling public key: %v", err)
	}
	return "v=DKIM1; k=rsa; p=" + base64.StdEncoding.EncodeToString(pub)
}

func dkimFixture(t *testing.T, name string) []byte {
	t.Helper()
	// filepath.Base strips any path components callers might pass, so this
	// can only ever read a file directly inside testdata/ — every caller in
	// this file passes a fixed literal, but that isn't visible to gosec's
	// static analysis (G304) without the explicit Base call.
	data, err := os.ReadFile(filepath.Join("testdata", filepath.Base(name)))
	if err != nil {
		t.Fatalf("reading fixture %s: %v", name, err)
	}
	return data
}

func dkimDNSName(selector, domain string) string {
	return selector + "._domainkey." + domain
}

// TestCheckDKIM_ValidSignaturePasses pins property 1: a message with a valid
// signature whose public key is served by the fake resolver yields
// StatusPass and one signature entry naming the signing domain.
func TestCheckDKIM_ValidSignaturePasses(t *testing.T) {
	pubTXT := dkimTestPublicKeyTXT(t)
	f := &fakeResolver{txt: map[string][]string{
		dkimDNSName(dkimSelector, dkimAlphaDomain): {pubTXT},
	}}
	in := Input{Raw: dkimFixture(t, "valid_single.eml")}

	got := CheckDKIM(context.Background(), f, DefaultConfig(), in)

	if got.Status != StatusPass {
		t.Fatalf("Status = %q, want %q (Err: %q)", got.Status, StatusPass, got.Err)
	}
	if len(got.Signatures) != 1 {
		t.Fatalf("Signatures = %+v, want exactly one entry", got.Signatures)
	}
	if got.Signatures[0].Domain != dkimAlphaDomain {
		t.Fatalf("Signatures[0].Domain = %q, want %q", got.Signatures[0].Domain, dkimAlphaDomain)
	}
	if got.Signatures[0].Status != StatusPass {
		t.Fatalf("Signatures[0].Status = %q, want %q", got.Signatures[0].Status, StatusPass)
	}
}

// TestCheckDKIM_ModifiedBodyFails pins property 2: a message whose body was
// modified after signing yields StatusFail — the body hash comparison fails
// even though the signature bytes themselves are untouched and the public
// key is available.
func TestCheckDKIM_ModifiedBodyFails(t *testing.T) {
	pubTXT := dkimTestPublicKeyTXT(t)
	f := &fakeResolver{txt: map[string][]string{
		dkimDNSName(dkimSelector, dkimAlphaDomain): {pubTXT},
	}}
	in := Input{Raw: dkimFixture(t, "body_modified.eml")}

	got := CheckDKIM(context.Background(), f, DefaultConfig(), in)

	if got.Status != StatusFail {
		t.Fatalf("Status = %q, want %q (Err: %q)", got.Status, StatusFail, got.Err)
	}
	if len(got.Signatures) != 1 || got.Signatures[0].Status != StatusFail {
		t.Fatalf("Signatures = %+v, want one entry with Status %q", got.Signatures, StatusFail)
	}
}

// TestCheckDKIM_NoSignatureYieldsNone pins property 3: a message with no
// DKIM-Signature header at all yields StatusNone — absence is not failure,
// and no DNS lookup is needed to reach that conclusion.
func TestCheckDKIM_NoSignatureYieldsNone(t *testing.T) {
	f := &fakeResolver{}
	in := Input{Raw: dkimFixture(t, "no_signature.eml")}

	got := CheckDKIM(context.Background(), f, DefaultConfig(), in)

	if got.Status != StatusNone {
		t.Fatalf("Status = %q, want %q (Err: %q)", got.Status, StatusNone, got.Err)
	}
	if len(got.Signatures) != 0 {
		t.Fatalf("Signatures = %+v, want none", got.Signatures)
	}
	if calls := f.calls.Load(); calls != 0 {
		t.Fatalf("calls = %d, want 0: a message with no signature needs no DNS lookup", calls)
	}
}

// TestCheckDKIM_MixedValidInvalidSignatures pins property 4: a message with
// two signatures, one valid (alpha) and one invalid (beta, corrupted after
// signing), yields StatusPass overall — at least one verified — and both
// entries appear in Signatures with their own status. DMARC alignment
// (Task 6) needs the per-signature detail, not just the aggregate.
func TestCheckDKIM_MixedValidInvalidSignatures(t *testing.T) {
	pubTXT := dkimTestPublicKeyTXT(t)
	f := &fakeResolver{txt: map[string][]string{
		dkimDNSName(dkimSelector, dkimAlphaDomain): {pubTXT},
		dkimDNSName(dkimSelector, dkimBetaDomain):  {pubTXT},
	}}
	in := Input{Raw: dkimFixture(t, "two_signatures.eml")}

	got := CheckDKIM(context.Background(), f, DefaultConfig(), in)

	if got.Status != StatusPass {
		t.Fatalf("Status = %q, want %q (Err: %q)", got.Status, StatusPass, got.Err)
	}
	if len(got.Signatures) != 2 {
		t.Fatalf("Signatures = %+v, want exactly two entries", got.Signatures)
	}

	byDomain := map[string]Status{}
	for _, sig := range got.Signatures {
		byDomain[sig.Domain] = sig.Status
	}
	if byDomain[dkimAlphaDomain] != StatusPass {
		t.Errorf("alpha signature Status = %q, want %q", byDomain[dkimAlphaDomain], StatusPass)
	}
	if byDomain[dkimBetaDomain] != StatusFail {
		t.Errorf("beta signature Status = %q, want %q (its signature was corrupted after signing)", byDomain[dkimBetaDomain], StatusFail)
	}
}

// TestCheckDKIM_SomePassSomeTempFail_OverallPass exercises CheckDKIM's
// aggregation rule at genuine multi-signature granularity: a message with
// one signature that verifies and a second whose public key fetch times out
// must still yield StatusPass overall. A verified signature is positive
// evidence; an unrelated DNS blip on a second signature must never downgrade
// it — that would let a resolver outage on one signing domain suppress a
// perfectly good signature from another.
//
// Reuses two_signatures.eml (alpha's real signature, beta's corrupted one)
// but never lets beta's corruption matter: beta's DNS name is put in
// tempFail instead of served, so verification bails out at the public-key
// fetch — before it would ever notice the corrupted b= tag.
func TestCheckDKIM_SomePassSomeTempFail_OverallPass(t *testing.T) {
	pubTXT := dkimTestPublicKeyTXT(t)
	f := &fakeResolver{
		txt: map[string][]string{
			dkimDNSName(dkimSelector, dkimAlphaDomain): {pubTXT},
		},
		tempFail: map[string]bool{
			dkimDNSName(dkimSelector, dkimBetaDomain): true,
		},
	}
	in := Input{Raw: dkimFixture(t, "two_signatures.eml")}

	got := CheckDKIM(context.Background(), f, DefaultConfig(), in)

	if got.Status != StatusPass {
		t.Fatalf("Status = %q, want %q (Err: %q)", got.Status, StatusPass, got.Err)
	}
	if len(got.Signatures) != 2 {
		t.Fatalf("Signatures = %+v, want exactly two entries", got.Signatures)
	}

	byDomain := map[string]Status{}
	for _, sig := range got.Signatures {
		byDomain[sig.Domain] = sig.Status
	}
	if byDomain[dkimAlphaDomain] != StatusPass {
		t.Errorf("alpha signature Status = %q, want %q", byDomain[dkimAlphaDomain], StatusPass)
	}
	if byDomain[dkimBetaDomain] != StatusTempError {
		t.Errorf("beta signature Status = %q, want %q (its key fetch was made to time out)", byDomain[dkimBetaDomain], StatusTempError)
	}
}

// TestCheckDKIM_MixedPermFailTempFail_OverallTempError exercises the other
// side of the same aggregation rule: when no signature verifies, but at
// least one couldn't be checked at all because of a DNS failure, the overall
// result must be StatusTempError, not StatusFail — reporting a confident
// forgery verdict here would be the same "resolver outage read as forgery"
// mistake property 5 guards against for a single signature, just one level
// up, and it is the case Task 6's DMARC alignment depends on: a domain
// publishing p=reject must not have legitimate mail rejected over a DNS
// blip.
//
// Reuses two_signatures.eml again: alpha's key is left out of the resolver
// entirely (a definitive "no key found" — permanent failure), and beta's
// DNS name is in tempFail (transient failure). Neither signature passes,
// but the transient one must keep the aggregate honest about "uncertain"
// rather than "forged".
func TestCheckDKIM_MixedPermFailTempFail_OverallTempError(t *testing.T) {
	f := &fakeResolver{
		tempFail: map[string]bool{
			dkimDNSName(dkimSelector, dkimBetaDomain): true,
		},
	}
	in := Input{Raw: dkimFixture(t, "two_signatures.eml")}

	got := CheckDKIM(context.Background(), f, DefaultConfig(), in)

	if got.Status == StatusFail {
		t.Fatalf("Status = %q, a DNS outage on one signature must never make the whole check read as a confirmed forgery", got.Status)
	}
	if got.Status != StatusTempError {
		t.Fatalf("Status = %q, want %q (Err: %q)", got.Status, StatusTempError, got.Err)
	}
	if len(got.Signatures) != 2 {
		t.Fatalf("Signatures = %+v, want exactly two entries", got.Signatures)
	}

	byDomain := map[string]Status{}
	for _, sig := range got.Signatures {
		byDomain[sig.Domain] = sig.Status
	}
	if byDomain[dkimAlphaDomain] != StatusPermError {
		t.Errorf("alpha signature Status = %q, want %q (no key published for it in this test)", byDomain[dkimAlphaDomain], StatusPermError)
	}
	if byDomain[dkimBetaDomain] != StatusTempError {
		t.Errorf("beta signature Status = %q, want %q (its key fetch was made to time out)", byDomain[dkimBetaDomain], StatusTempError)
	}
}

// TestCheckDKIM_DNSFailureYieldsTempErrorNeverFail pins property 5: a
// transient DNS failure while fetching the signature's public key yields
// StatusTempError for that signature — never StatusFail, which would turn a
// resolver outage into a forged-signature verdict.
func TestCheckDKIM_DNSFailureYieldsTempErrorNeverFail(t *testing.T) {
	f := &fakeResolver{
		tempFail: map[string]bool{dkimDNSName(dkimSelector, dkimAlphaDomain): true},
	}
	in := Input{Raw: dkimFixture(t, "valid_single.eml")}

	got := CheckDKIM(context.Background(), f, DefaultConfig(), in)

	if len(got.Signatures) != 1 {
		t.Fatalf("Signatures = %+v, want exactly one entry", got.Signatures)
	}
	if got.Signatures[0].Status == StatusFail {
		t.Fatalf("Signatures[0].Status = %q, a DNS outage must never be reported as Fail", got.Signatures[0].Status)
	}
	if got.Signatures[0].Status != StatusTempError {
		t.Fatalf("Signatures[0].Status = %q, want %q", got.Signatures[0].Status, StatusTempError)
	}
	if got.Status == StatusFail {
		t.Fatalf("Status = %q, a DNS outage must never make the overall check read as Fail", got.Status)
	}
}

// TestCheckDKIM_DNSRefusalYieldsTempErrorNotPermError extends property 5 to
// the failure shape go-msgauth/dkim's own classifier misses: a resolver
// refusal (REFUSED/NOTIMP/FORMERR — routine in production, e.g. a
// rate-limited recursor or a resolver ACL) produces a *net.DNSError with
// neither IsNotFound nor Temporary set. go-msgauth/dkim's queryDNSTXT only
// recognises a failure as temporary via `err.(net.Error)` with
// `.Temporary() == true`; anything else — this shape included — falls
// through to its permFailError branch, which reads exactly like "no key
// exists for this signature", a permanent, forgery-shaped verdict. wrapDNSErr
// (shared with dmarc.go's LookupTXT bridge — see its doc comment in
// dmarc.go) promotes this to something go-msgauth/dkim's own check
// recognises as temporary before the library ever sees it.
func TestCheckDKIM_DNSRefusalYieldsTempErrorNotPermError(t *testing.T) {
	f := &fakeResolver{
		refused: map[string]bool{dkimDNSName(dkimSelector, dkimAlphaDomain): true},
	}
	in := Input{Raw: dkimFixture(t, "valid_single.eml")}

	got := CheckDKIM(context.Background(), f, DefaultConfig(), in)

	if len(got.Signatures) != 1 {
		t.Fatalf("Signatures = %+v, want exactly one entry", got.Signatures)
	}
	if got.Signatures[0].Status == StatusPermError {
		t.Fatalf("Signatures[0].Status = %q, a resolver refusal must not be reported as a permanent failure", got.Signatures[0].Status)
	}
	if got.Signatures[0].Status != StatusTempError {
		t.Fatalf("Signatures[0].Status = %q, want %q", got.Signatures[0].Status, StatusTempError)
	}
	if got.Status != StatusTempError {
		t.Fatalf("Status = %q, want %q", got.Status, StatusTempError)
	}
}

// TestCheckDKIM_MaxSignaturesLimitsDNSLookups pins property 6, the DoS guard
// the legacy code left off: a message carrying more signatures than
// Config.MaxDKIMSignatures must not cause more than that many DNS lookups.
// many_signatures.eml carries 15 chained signatures, none of whose
// selectors are present in the fake resolver's map, so every verified
// signature costs exactly one lookup (a quick "no key found" permanent
// failure, never reaching the cryptographic steps) — asserting the call
// count is a direct check on the guard, not an inference from Status.
func TestCheckDKIM_MaxSignaturesLimitsDNSLookups(t *testing.T) {
	f := &fakeResolver{}
	cfg := DefaultConfig()
	cfg.MaxDKIMSignatures = 3
	in := Input{Raw: dkimFixture(t, "many_signatures.eml")}

	got := CheckDKIM(context.Background(), f, cfg, in)

	if calls := f.calls.Load(); calls != int64(cfg.MaxDKIMSignatures) {
		t.Fatalf("calls = %d, want exactly %d: MaxDKIMSignatures was not enforced", calls, cfg.MaxDKIMSignatures)
	}
	if len(got.Signatures) != cfg.MaxDKIMSignatures {
		t.Fatalf("Signatures = %d entries, want %d (the excess must be dropped, not verified)", len(got.Signatures), cfg.MaxDKIMSignatures)
	}
}

// TestCheckDKIM_DisabledSkipsDNS pins property 7: Config.EnableDKIM == false
// yields StatusNone with no DNS query at all, even for a message whose
// signature and public key would otherwise verify.
func TestCheckDKIM_DisabledSkipsDNS(t *testing.T) {
	pubTXT := dkimTestPublicKeyTXT(t)
	f := &fakeResolver{txt: map[string][]string{
		dkimDNSName(dkimSelector, dkimAlphaDomain): {pubTXT},
	}}
	cfg := DefaultConfig()
	cfg.EnableDKIM = false
	in := Input{Raw: dkimFixture(t, "valid_single.eml")}

	got := CheckDKIM(context.Background(), f, cfg, in)

	if got.Status != StatusNone {
		t.Fatalf("Status = %q, want %q", got.Status, StatusNone)
	}
	if calls := f.calls.Load(); calls != 0 {
		t.Fatalf("calls = %d, want 0: EnableDKIM=false must not query DNS", calls)
	}
}

// TestCheckDKIM_SignatureNeverCarriesSelector pins property 8: DKIMSignature
// never carries a selector. go-msgauth's Verification type does not expose
// one, so inventing a value to populate here would put a lie in the
// Authentication-Results header. This is asserted structurally — over the
// type itself — so that a future edit adding a "Selector" field to
// DKIMSignature fails this test even before anyone gets around to
// populating it with an invented value.
func TestCheckDKIM_SignatureNeverCarriesSelector(t *testing.T) {
	typ := reflect.TypeOf(DKIMSignature{})
	wantFields := map[string]bool{"Domain": true, "Status": true}
	if typ.NumField() != len(wantFields) {
		t.Fatalf("DKIMSignature has %d fields, want exactly %v", typ.NumField(), wantFields)
	}
	for i := 0; i < typ.NumField(); i++ {
		name := typ.Field(i).Name
		if !wantFields[name] {
			t.Fatalf("DKIMSignature has unexpected field %q — if this is a selector, do not populate it: go-msgauth does not expose one, so any value here would be invented", name)
		}
	}

	// Belt and braces: run a real verification and confirm the populated
	// entry carries only what the type allows.
	pubTXT := dkimTestPublicKeyTXT(t)
	f := &fakeResolver{txt: map[string][]string{
		dkimDNSName(dkimSelector, dkimAlphaDomain): {pubTXT},
	}}
	in := Input{Raw: dkimFixture(t, "valid_single.eml")}
	got := CheckDKIM(context.Background(), f, DefaultConfig(), in)
	if len(got.Signatures) != 1 {
		t.Fatalf("Signatures = %+v, want exactly one entry", got.Signatures)
	}
}
