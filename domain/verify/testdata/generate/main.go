// Command generate produces the DKIM test fixtures under domain/verify/testdata/.
//
// It is not part of any build: this directory is named "testdata", which Go
// tooling (go build ./..., go vet ./..., go test ./...) skips automatically,
// so this main package never needs a "//go:build ignore" tag to stay out of
// the module's regular builds.
//
// Run it with:
//
//	go run ./domain/verify/testdata/generate
//
// from the repository root. It is idempotent in the sense that re-running it
// regenerates functionally equivalent fixtures — the DKIM "t=" (signing
// time) tag will differ between runs, but no fixture depends on a specific
// value, only on whether verification passes or fails. If the committed key
// file (dkim_test_key_DO_NOT_USE_IN_PRODUCTION.pem) already exists, it is
// reused rather than regenerated, so the public key served by the fake
// resolver in dkim_test.go (which is derived from this same key file at test
// time) keeps working without also needing to be re-pasted anywhere.
//
// Why this exists at all rather than signing fixtures inline in the test:
// the whole point of these fixtures is to exercise the real go-msgauth
// verifier against bytes it did not just produce for itself in the same
// process. Generating them once, out of band, and committing the result is
// what makes the test's "valid signature" case load-bearing.
package main

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"

	"github.com/emersion/go-msgauth/dkim"
)

const (
	keyFileName = "dkim_test_key_DO_NOT_USE_IN_PRODUCTION.pem"

	// Domains and selectors used across the fixtures. None of these are
	// real domains; they exist only as map keys in dkim_test.go's fake
	// resolver.
	alphaDomain = "alpha.dkimtest.mailvault.invalid"
	betaDomain  = "beta.dkimtest.mailvault.invalid"
	manyDomain  = "manysig.dkimtest.mailvault.invalid"
	selector    = "sel"
)

const mailHeaders = "From: Alice <alice@" + alphaDomain + ">\r\n" +
	"To: Bob <bob@example.net>\r\n" +
	"Subject: DKIM fixture message\r\n" +
	"Date: Mon, 17 Aug 2026 09:00:00 +0000\r\n" +
	"Message-Id: <fixture@" + alphaDomain + ">\r\n"

const mailBody = "This is a fixture message used by domain/verify's DKIM tests.\r\n" +
	"\r\n" +
	"It carries no real content.\r\n"

const mailString = mailHeaders + "\r\n" + mailBody

func main() {
	dir, err := os.Getwd()
	if err != nil {
		log.Fatal(err)
	}
	// The working directory varies with how this is invoked: "go run
	// ./domain/verify/testdata/generate" from the repo root, "go run ."
	// from inside this directory, or "go generate ./..." from
	// domain/verify (go generate runs in the directory of the file
	// carrying the directive, i.e. dkim.go's own package dir). Finding the
	// module root and working down from there is robust to all three.
	root, err := moduleRoot(dir)
	if err != nil {
		log.Fatal(err)
	}
	testdataDir := filepath.Join(root, "domain", "verify", "testdata")

	key, err := loadOrCreateKey(filepath.Join(testdataDir, keyFileName))
	if err != nil {
		log.Fatal(err)
	}

	// 1. no_signature.eml: the base message, never signed. Pins property 3
	// (StatusNone for a message with no DKIM-Signature header at all).
	writeFile(filepath.Join(testdataDir, "no_signature.eml"), []byte(mailString))

	// 2. valid_single.eml: one genuine signature. Pins property 1.
	validSingle := sign(mailString, alphaDomain, selector, key)
	writeFile(filepath.Join(testdataDir, "valid_single.eml"), []byte(validSingle))

	// 3. body_modified.eml: the same signed message, with the body changed
	// after signing. The signature (and its body hash) is left untouched, so
	// verification must fail on the body hash comparison. Pins property 2.
	bodyModified := strings.Replace(validSingle, mailBody,
		mailBody+"This line was added after the message was signed.\r\n", 1)
	if bodyModified == validSingle {
		log.Fatal("body_modified.eml: replacement did not change anything")
	}
	writeFile(filepath.Join(testdataDir, "body_modified.eml"), []byte(bodyModified))

	// 4. two_signatures.eml: alpha's signature (valid, left alone) plus a
	// second signature from beta signed on top of it, then corrupted so it
	// fails to verify. Pins property 4 (mixed valid/invalid signatures).
	twoSigned := sign(validSingle, betaDomain, selector, key)
	twoSignatures := corruptFirstSignature(twoSigned)
	writeFile(filepath.Join(testdataDir, "two_signatures.eml"), []byte(twoSignatures))

	// 5. many_signatures.eml: 15 chained signatures, all for domains not
	// present in the fake resolver's map, so each verified signature costs
	// exactly one DNS lookup and fails quickly (no key found) without ever
	// reaching the cryptographic steps. Pins property 6: with
	// Config.MaxDKIMSignatures = 10, no more than 10 lookups may happen even
	// though 15 signatures are present.
	many := mailString
	const manySignatureCount = 15
	for i := 0; i < manySignatureCount; i++ {
		many = sign(many, manyDomain, fmt.Sprintf("%s%d", selector, i), key)
	}
	writeFile(filepath.Join(testdataDir, "many_signatures.eml"), []byte(many))

	fmt.Println("wrote fixtures to", testdataDir)
}

func sign(message, domain, selector string, key *rsa.PrivateKey) string {
	var b strings.Builder
	err := dkim.Sign(&b, strings.NewReader(message), &dkim.SignOptions{
		Domain:   domain,
		Selector: selector,
		Signer:   key,
	})
	if err != nil {
		log.Fatalf("signing for %s/%s: %v", selector, domain, err)
	}
	return b.String()
}

// corruptFirstSignature flips bytes in the topmost DKIM-Signature header's
// b= (signature) value, so the signature no longer verifies while every
// other tag — including bh=, which would otherwise still match — is left
// intact. dkim.Sign prepends its new header above whatever was already
// present, so the topmost DKIM-Signature belongs to the most recently added
// signature.
func corruptFirstSignature(message string) string {
	const marker = "DKIM-Signature:"
	start := strings.Index(message, marker)
	if start < 0 {
		log.Fatal("corruptFirstSignature: no DKIM-Signature header found")
	}
	// The header block ends at the first blank line (\r\n\r\n).
	end := strings.Index(message[start:], "\r\n\r\n")
	if end < 0 {
		log.Fatal("corruptFirstSignature: unterminated header block")
	}
	end += start

	header := message[start:end]
	bIdx := strings.Index(header, "b=")
	if bIdx < 0 {
		log.Fatal("corruptFirstSignature: no b= tag found")
	}
	// Flip a byte a few characters into the base64 signature value — well
	// past "b=" itself, and not touching the folding whitespace the encoder
	// inserts every ~75 columns.
	flipAt := bIdx + 6
	corruptedHeader := []byte(header)
	orig := corruptedHeader[flipAt]
	replacement := byte('A')
	if orig == 'A' {
		replacement = 'B'
	}
	corruptedHeader[flipAt] = replacement

	return message[:start] + string(corruptedHeader) + message[end:]
}

// moduleRoot walks upward from dir looking for go.mod.
func moduleRoot(dir string) (string, error) {
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return dir, nil
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return "", fmt.Errorf("no go.mod found above %s", dir)
		}
		dir = parent
	}
}

func loadOrCreateKey(path string) (*rsa.PrivateKey, error) {
	if data, err := os.ReadFile(path); err == nil { //nolint:gosec // path is built from this file's own constants, not attacker input; this whole command is a local dev tool, never deployed
		block, _ := pem.Decode(data)
		if block == nil {
			return nil, fmt.Errorf("%s: no PEM block found", path)
		}
		return x509.ParsePKCS1PrivateKey(block.Bytes)
	} else if !os.IsNotExist(err) {
		return nil, err
	}

	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, err
	}
	block := &pem.Block{
		Type:  "RSA TEST PRIVATE KEY - DO NOT USE IN PRODUCTION",
		Bytes: x509.MarshalPKCS1PrivateKey(key),
	}
	if err := os.WriteFile(path, pem.EncodeToMemory(block), 0o600); err != nil {
		return nil, err
	}
	return key, nil
}

func writeFile(path string, data []byte) {
	if err := os.WriteFile(path, data, 0o600); err != nil {
		log.Fatal(err)
	}
}
