package cli

import (
	"encoding/json"
	"go/ast"
	"go/parser"
	"go/token"
	"io"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/mailvault/mailvault/pkg/mailvault"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// stringConsts reads the string constants whose names start with prefix
// from the Go file at path, as name to value. The error codes are the
// contract between three packages that do not import one another's
// constants, so the tests below read the declarations themselves: a code
// added in one place and forgotten in the next fails here, with no list in
// this file to forget as well.
func stringConsts(t *testing.T, path, prefix string) map[string]string {
	t.Helper()
	file, err := parser.ParseFile(token.NewFileSet(), path, nil, 0)
	require.NoError(t, err)

	consts := map[string]string{}
	for _, decl := range file.Decls {
		gen, ok := decl.(*ast.GenDecl)
		if !ok || gen.Tok != token.CONST {
			continue
		}
		for _, spec := range gen.Specs {
			vs, ok := spec.(*ast.ValueSpec)
			if !ok {
				continue
			}
			for i, name := range vs.Names {
				if !strings.HasPrefix(name.Name, prefix) || i >= len(vs.Values) {
					continue
				}
				lit, ok := vs.Values[i].(*ast.BasicLit)
				if !ok || lit.Kind != token.STRING {
					continue
				}
				value, err := strconv.Unquote(lit.Value)
				require.NoError(t, err)
				consts[name.Name] = value
			}
		}
	}
	require.NotEmpty(t, consts, "no %s* string constants in %s: the file or the naming has changed", prefix, path)
	return consts
}

func values(m map[string]string) []string {
	out := make([]string, 0, len(m))
	for _, v := range m {
		out = append(out, v)
	}
	slices.Sort(out)
	return out
}

// internalRouteCodes are answered only by /internal/v1, which the smtp role
// calls and no SDK client does: the resolve outcomes and the two deposit
// refusals. They are not part of what pkg/mailvault promises.
//
// domain_contested is not among them although resolve answers it too: the
// verify route answers it to SDK clients.
var internalRouteCodes = []string{
	"domain_not_found", "domain_not_verified", "recipient_not_found", "capability_required",
	"too_large", "inbox_full",
}

// TestErrorCodes_TheSDKExportsEveryPublicCodeOfTheAPI: a client branches on
// the code, and can only do that against a name the SDK gives it. Without
// one, endpoint_not_verified reached callers as a bare string that nothing
// documented.
func TestErrorCodes_TheSDKExportsEveryPublicCodeOfTheAPI(t *testing.T) {
	api := stringConsts(t, "../api/respond.go", "code")
	sdk := values(stringConsts(t, "../../pkg/mailvault/errors.go", "Code"))

	for _, code := range internalRouteCodes {
		require.Contains(t, values(api), code, "internalRouteCodes names a code the API no longer has")
	}
	for name, code := range api {
		if slices.Contains(internalRouteCodes, code) {
			continue
		}
		assert.Contains(t, sdk, code, "the API answers %q (%s) but pkg/mailvault exports no constant for it", code, name)
	}
	for _, code := range sdk {
		assert.Contains(t, values(api), code, "pkg/mailvault exports %q, which the API never answers", code)
	}
}

// TestErrorCodes_EveryCodeOfTheSDKHasAChosenExitCode: an API code that
// exitCodeFor does not know falls through to 1, "unexpected", which tells a
// script nothing. Each one is listed here with the exit code chosen for it,
// so a new code cannot reach the CLI without that choice being made.
func TestErrorCodes_EveryCodeOfTheSDKHasAChosenExitCode(t *testing.T) {
	chosen := map[string]int{
		mailvault.CodeValidation:          exitValidation,
		mailvault.CodeUnauthorized:        exitUnauthorized,
		mailvault.CodeForbidden:           exitUnauthorized,
		mailvault.CodeNotFound:            exitNotFound,
		mailvault.CodeConflict:            exitConflict,
		mailvault.CodeVerificationFailed:  exitUnverified,
		mailvault.CodeDNSUnavailable:      exitUnavailable,
		mailvault.CodeInternal:            exitUnavailable,
		mailvault.CodeTooManyRequests:     exitUnavailable,
		mailvault.CodeEndpointNotVerified: exitEndpointUnverified,
		mailvault.CodeDomainContested:     exitContested,
		// Refused because of the state the account is in, with nothing
		// written. `keys revoke` turns it into a question before it gets
		// this far.
		mailvault.CodeLastKey: exitConflict,
		// The CLI never sends a method a route does not take: if the server
		// says so, something is wrong that no exit code describes.
		mailvault.CodeMethodNotAllowed: exitFailure,
	}
	for name, code := range stringConsts(t, "../../pkg/mailvault/errors.go", "Code") {
		want, ok := chosen[code]
		if !assert.True(t, ok, "%s (%q) has no exit code chosen for it in this test", name, code) {
			continue
		}
		assert.Equal(t, want, exitCodeFor(&mailvault.Error{Code: code}), "%s (%q)", name, code)
	}

	assert.NotEqual(t, chosen[mailvault.CodeVerificationFailed], chosen[mailvault.CodeEndpointNotVerified],
		"a domain whose TXT record is missing and an endpoint that failed its handshake are different things to wait for")
}

// TestEndpointVerify_AFailedHandshakeHasItsOwnExitCode runs the command
// against a server whose handshake fails, in both output modes.
func TestEndpointVerify_AFailedHandshakeHasItsOwnExitCode(t *testing.T) {
	const message = "endpoint: endpoint is not verified: the endpoint answered 503"
	h := newHarness(t)
	h.registerAccount(t)
	addEndpoint(t, h, "prod")
	apiURL := h.proxy(t, func(w http.ResponseWriter, r *http.Request) bool {
		if r.Method != http.MethodPost || !strings.HasSuffix(r.URL.Path, "/verify") {
			return false
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusUnprocessableEntity)
		_, _ = io.WriteString(w, `{"error":"endpoint_not_verified","message":"`+message+`"}`)
		return true
	})

	code, stdout, stderr := h.run(t, "--api-url", apiURL, "endpoint", "verify", "prod")
	assert.Equal(t, 10, code)
	assert.Empty(t, stdout)
	assert.Equal(t, "Error: "+message+"\n", stderr)

	code, stdout, stderr = h.run(t, "--api-url", apiURL, "--output", "json", "endpoint", "verify", "prod")
	assert.Equal(t, 10, code)
	assert.Empty(t, stdout)
	var env struct {
		Error   string `json:"error"`
		Message string `json:"message"`
	}
	require.NoError(t, json.Unmarshal([]byte(stderr), &env))
	assert.Equal(t, mailvault.CodeEndpointNotVerified, env.Error)
	assert.Equal(t, message, env.Message)
}
