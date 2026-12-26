package cli

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"unicode"

	"github.com/mailvault/mailvault/pkg/mailvault"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// isolateEnv blanks every MAILVAULT_* variable and points the config at a
// temp directory, so a developer's own environment cannot change what a test
// sees. env is applied afterwards, for a test that needs one of them set.
func isolateEnv(t *testing.T, env map[string]string) {
	t.Helper()
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	t.Setenv("MAILVAULT_CONFIG", "")
	t.Setenv("MAILVAULT_API_URL", "")
	t.Setenv("MAILVAULT_API_KEY", "")
	t.Setenv("MAILVAULT_OUTPUT", "")
	t.Setenv("MAILVAULT_INSECURE", "")
	t.Setenv("MAILVAULT_INBOX_IDENTITY", "")
	for k, v := range env {
		t.Setenv(k, v)
	}
}

// runEnv executes the CLI with args in an isolated environment plus env. It
// returns the exit code and whatever landed on each stream.
func runEnv(t *testing.T, env map[string]string, args ...string) (int, string, string) {
	t.Helper()
	isolateEnv(t, env)

	var stdout, stderr bytes.Buffer
	code := Execute(args, strings.NewReader(""), &stdout, &stderr)
	return code, stdout.String(), stderr.String()
}

// run executes the CLI with args in an isolated environment: a temp config
// directory and no inherited MAILVAULT_* variables.
func run(t *testing.T, args ...string) (int, string, string) {
	t.Helper()
	return runEnv(t, nil, args...)
}

func TestExecute_NoArgsPrintsHelp(t *testing.T) {
	code, stdout, _ := run(t)
	assert.Equal(t, 0, code)
	assert.Contains(t, stdout, "mailvault")
	assert.Contains(t, stdout, "Available Commands")
}

func TestExecute_UnknownCommandIsAUsageError(t *testing.T) {
	code, _, stderr := run(t, "nonsense")
	assert.Equal(t, 2, code)
	assert.Contains(t, stderr, "unknown command")
}

func TestExecute_UnknownFlagIsAUsageError(t *testing.T) {
	code, _, stderr := run(t, "--nope")
	assert.Equal(t, 2, code)
	assert.Contains(t, stderr, "unknown flag")
}

func TestExecute_BadOutputModeIsAUsageError(t *testing.T) {
	code, _, stderr := run(t, "--output", "yaml", "whoami")
	assert.Equal(t, 2, code)
	assert.Contains(t, stderr, "--output must be text or json")
}

// newTestGlobalsEnv returns globals resolved against the isolated
// environment plus env, with tweak applied to the pre-resolve state so a test
// can stand in for what cobra leaves behind after parsing flags.
func newTestGlobalsEnv(t *testing.T, apiURL, apiKey string, env map[string]string, tweak func(*globals)) *globals {
	t.Helper()
	isolateEnv(t, env)

	g := &globals{
		apiURL:  apiURL,
		apiKey:  apiKey,
		timeout: 30 * time.Second,
		stdout:  io.Discard,
		stderr:  io.Discard,
	}
	if tweak != nil {
		tweak(g)
	}
	require.NoError(t, g.resolve(true))
	return g
}

// newTestGlobals returns globals resolved against an isolated, empty
// environment, so a developer's own MAILVAULT_* variables cannot change what a
// test sees.
func newTestGlobals(t *testing.T, apiURL, apiKey string) *globals {
	t.Helper()
	return newTestGlobalsEnv(t, apiURL, apiKey, nil, nil)
}

// setFlag makes flagChanged report name as explicitly given on the command
// line, which is what cobra's pflag.FlagSet.Changed does for a real
// invocation.
func setFlag(name string) func(*globals) {
	return func(g *globals) {
		g.flagChanged = func(n string) bool { return n == name }
	}
}

// The next three tests drive globals.client() directly rather than through a
// command. Every command that calls it is added in Tasks 7-9, but the rules it
// enforces belong to this task, so they are tested where they live.

func TestClient_MissingAPIURLIsAUsageError(t *testing.T) {
	_, err := newTestGlobals(t, "", "").client()

	require.Error(t, err)
	assert.Equal(t, 2, exitCodeFor(err))
	assert.Equal(t, "usage", errorCodeFor(err))
	assert.Contains(t, err.Error(), "no api url configured")
	assert.Contains(t, err.Error(), "mailvault login")
}

func TestClient_PlainHTTPToARemoteHostIsRefused(t *testing.T) {
	_, err := newTestGlobals(t, "http://mail.example.com", "k").client()

	require.Error(t, err)
	assert.Equal(t, 2, exitCodeFor(err), "a bad base URL is the operator's input, not a server failure")
	assert.Contains(t, err.Error(), "plain http")
}

// The way round the refusal is named in the words of whoever is reading: a
// flag for the person at the command line, and nothing about the Go option
// the client library takes, which they have no way to pass.
func TestExecute_ThePlainHTTPRefusalNamesTheFlag(t *testing.T) {
	for _, output := range []string{"text", "json"} {
		code, stdout, stderr := run(t, "--api-url", "http://mail.example.com", "--api-key", "k", "--output", output, "whoami")

		assert.Equal(t, 2, code, output)
		assert.Empty(t, stdout, output)
		assert.Contains(t, stderr, "plain http", output)
		assert.Contains(t, stderr, `mail.example.com`, output)
		assert.Contains(t, stderr, "https", output)
		assert.Contains(t, stderr, "--insecure", output)
		assert.Contains(t, stderr, "already protected", output)
		assert.NotContains(t, stderr, "WithInsecureHTTP", output)
	}

	// And with the flag the request goes out: refused by nobody here, it
	// fails on the network instead, which is a different exit code.
	code, _, stderr := run(t, "--api-url", "http://mail.example.invalid", "--api-key", "k", "--insecure", "--timeout", "2s", "whoami")
	assert.NotEqual(t, 2, code, stderr)
	assert.NotContains(t, stderr, "plain http")
}

func TestClient_PlainHTTPToLoopbackIsAllowed(t *testing.T) {
	c, err := newTestGlobals(t, "http://127.0.0.1:3000", "k").client()

	require.NoError(t, err, "local development must not need --insecure")
	assert.NotNil(t, c)
}

// TestClient_ValidHTTPSURLBuildsAClient covers a success path the three tests
// above do not: a valid, non-loopback https URL must actually build a client.
func TestClient_ValidHTTPSURLBuildsAClient(t *testing.T) {
	c, err := newTestGlobals(t, "https://mail.example.com", "k").client()

	require.NoError(t, err)
	assert.NotNil(t, c)
}

func TestExecute_VersionPrintsAVersion(t *testing.T) {
	code, stdout, _ := run(t, "version")
	assert.Equal(t, 0, code)
	assert.Contains(t, stdout, "version:")
	assert.NotEmpty(t, strings.TrimSpace(stdout))
}

func TestExecute_VersionInJSON(t *testing.T) {
	code, stdout, _ := run(t, "--output", "json", "version")
	assert.Equal(t, 0, code)
	assert.Contains(t, stdout, `"version"`)
}

func TestExecute_ErrorsGoToStderrNotStdout(t *testing.T) {
	code, stdout, stderr := run(t, "--output", "json", "nonsense")
	assert.Equal(t, 2, code)
	assert.Empty(t, stdout, "stdout must stay parseable as JSON, so errors never go there")
	assert.Contains(t, stderr, `"error":"usage"`)
}

// TestResolve_PrecedenceIsFlagThenEnvThenFile pins the rule that makes the
// CLI usable in CI: a container can supply everything through the
// environment, and a one-off flag overrides whatever is stored.
func TestResolve_PrecedenceIsFlagThenEnvThenFile(t *testing.T) {
	configDir := t.TempDir()
	path := filepath.Join(configDir, "mailvault", "config.json")
	require.NoError(t, SaveConfig(path, Config{APIURL: "https://from-file.example", APIKey: "key-from-file"}))

	setup := func(t *testing.T) {
		t.Helper()
		t.Setenv("XDG_CONFIG_HOME", configDir)
		t.Setenv("MAILVAULT_CONFIG", "")
		t.Setenv("MAILVAULT_API_URL", "")
		t.Setenv("MAILVAULT_API_KEY", "")
	}

	t.Run("the file supplies both when nothing else does", func(t *testing.T) {
		setup(t)
		g := &globals{stdout: io.Discard, stderr: io.Discard}
		require.NoError(t, g.resolve(true))
		assert.Equal(t, "https://from-file.example", g.apiURL)
		assert.Equal(t, "key-from-file", g.apiKey)
	})

	t.Run("the environment beats the file", func(t *testing.T) {
		setup(t)
		t.Setenv("MAILVAULT_API_URL", "https://from-env.example")
		t.Setenv("MAILVAULT_API_KEY", "key-from-env")

		g := &globals{stdout: io.Discard, stderr: io.Discard}
		require.NoError(t, g.resolve(true))
		assert.Equal(t, "https://from-env.example", g.apiURL)
		assert.Equal(t, "key-from-env", g.apiKey)
	})

	t.Run("a flag beats the environment", func(t *testing.T) {
		setup(t)
		t.Setenv("MAILVAULT_API_URL", "https://from-env.example")
		t.Setenv("MAILVAULT_API_KEY", "key-from-env")

		// A set flag is a non-empty field on globals before resolve runs,
		// which is exactly what cobra leaves behind.
		g := &globals{apiURL: "https://from-flag.example", apiKey: "key-from-flag", stdout: io.Discard, stderr: io.Discard}
		require.NoError(t, g.resolve(true))
		assert.Equal(t, "https://from-flag.example", g.apiURL)
		assert.Equal(t, "key-from-flag", g.apiKey)
	})

	t.Run("MAILVAULT_CONFIG redirects the file that is read", func(t *testing.T) {
		setup(t)
		other := filepath.Join(t.TempDir(), "elsewhere.json")
		require.NoError(t, SaveConfig(other, Config{APIURL: "https://elsewhere.example", APIKey: "key-elsewhere"}))
		t.Setenv("MAILVAULT_CONFIG", other)

		g := &globals{stdout: io.Discard, stderr: io.Discard}
		require.NoError(t, g.resolve(true))
		assert.Equal(t, "https://elsewhere.example", g.apiURL)
		assert.Equal(t, "key-elsewhere", g.apiKey)
	})

	t.Run("an unreadable config is a config error, not a usage one", func(t *testing.T) {
		setup(t)
		bad := filepath.Join(t.TempDir(), "bad.json")
		require.NoError(t, os.WriteFile(bad, []byte(`{"api_key":"x"}`), 0o600))
		//nolint:gosec // G302: intentionally testing rejection of a loosely-permissioned file
		require.NoError(t, os.Chmod(bad, 0o644))
		t.Setenv("MAILVAULT_CONFIG", bad)

		g := &globals{stdout: io.Discard, stderr: io.Discard}
		err := g.resolve(true)
		require.Error(t, err)
		assert.Equal(t, "config", errorCodeFor(err))
		assert.Equal(t, 2, exitCodeFor(err))
	})
}

func TestExitCodeFor(t *testing.T) {
	tests := []struct {
		name string
		err  error
		want int
	}{
		{"unauthorized", &mailvault.Error{StatusCode: 401, Code: mailvault.CodeUnauthorized}, 3},
		{"forbidden", &mailvault.Error{StatusCode: 403, Code: mailvault.CodeForbidden}, 3},
		{"not found", &mailvault.Error{StatusCode: 404, Code: mailvault.CodeNotFound}, 4},
		{"conflict", &mailvault.Error{StatusCode: 409, Code: mailvault.CodeConflict}, 5},
		{"validation", &mailvault.Error{StatusCode: 400, Code: mailvault.CodeValidation}, 6},
		{"verification failed", &mailvault.Error{StatusCode: 422, Code: mailvault.CodeVerificationFailed}, 8},
		{"endpoint not verified", &mailvault.Error{StatusCode: 422, Code: mailvault.CodeEndpointNotVerified}, 10},
		{"dns unavailable", &mailvault.Error{StatusCode: 503, Code: mailvault.CodeDNSUnavailable}, 7},
		{"server error", &mailvault.Error{StatusCode: 500, Code: mailvault.CodeInternal}, 7},
		{"method not allowed", &mailvault.Error{StatusCode: 405, Code: mailvault.CodeMethodNotAllowed}, 1},
		{"no key configured", mailvault.ErrNoAPIKey, 3},
		{"transport failure", &url.Error{Op: "Get", URL: "https://x", Err: errors.New("refused")}, 7},
		{"usage", usagef("bad"), 2},
		{"no mail", &codedError{code: exitNoMail, kind: "no_mail", err: errors.New("nothing arrived")}, 9},
		{"config", configError(errors.New("mode 0644")), 2},
		{"anything else", errors.New("boom"), 1},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, exitCodeFor(tt.err))
		})
	}
}

func TestExitCodeFor_TooManyRequestsIsRetryable(t *testing.T) {
	err := &mailvault.Error{StatusCode: 429, Code: mailvault.CodeTooManyRequests}
	assert.Equal(t, exitUnavailable, exitCodeFor(err))
}

func TestErrorCodeFor(t *testing.T) {
	assert.Equal(t, "usage", errorCodeFor(usagef("bad")))
	assert.Equal(t, "config", errorCodeFor(configError(errors.New("x"))))
	assert.Equal(t, "network", errorCodeFor(&url.Error{Op: "Get", URL: "https://x", Err: errors.New("refused")}))
	assert.Equal(t, mailvault.CodeConflict, errorCodeFor(&mailvault.Error{Code: mailvault.CodeConflict}))
	assert.Equal(t, "internal", errorCodeFor(errors.New("boom")))
}

func TestPrinter_TableAligns(t *testing.T) {
	var out bytes.Buffer
	p := &printer{out: &out, err: &out}
	p.Table([]string{"NAME", "VALUE"}, [][]string{{"a", "1"}, {"longer", "2"}})

	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	require.Len(t, lines, 3)
	assert.True(t, strings.HasPrefix(lines[0], "NAME"))
	assert.Equal(t, strings.Index(lines[1], "1"), strings.Index(lines[2], "2"),
		"values must line up in a column")
}

func TestPrinter_JSONGoesToStdoutOnly(t *testing.T) {
	var out, errOut bytes.Buffer
	p := &printer{out: &out, err: &errOut, json: true}
	require.NoError(t, p.JSON(map[string]string{"a": "b"}))
	p.Notef("a note")

	assert.JSONEq(t, `{"a":"b"}`, out.String())
	assert.Contains(t, errOut.String(), "a note")
	assert.NotContains(t, out.String(), "a note")
}

func TestFormatTimePtr(t *testing.T) {
	assert.Equal(t, "-", formatTimePtr(nil))
	assert.Equal(t, "-", formatTime(time.Time{}))
}

// TestResolve_InsecureIsValueBasedAndTheFlagWins covers the single control
// that stands between a bearer API key and a plaintext connection to a remote
// host. MAILVAULT_INSECURE is parsed as a boolean rather than tested for
// presence, so setting it to a falsy value cannot switch plaintext on, and an
// explicitly-given flag beats it in both directions.
func TestResolve_InsecureIsValueBasedAndTheFlagWins(t *testing.T) {
	const remote = "http://mail.example.com"

	tests := []struct {
		name        string
		env         map[string]string
		tweak       func(*globals)
		wantAllowed bool
	}{
		{
			name:        "the --insecure flag lifts the refusal",
			tweak:       func(g *globals) { g.insecure = true; setFlag("insecure")(g) },
			wantAllowed: true,
		},
		{
			name:        "MAILVAULT_INSECURE=true lifts the refusal",
			env:         map[string]string{"MAILVAULT_INSECURE": "true"},
			wantAllowed: true,
		},
		{
			name: "MAILVAULT_INSECURE=false does not lift the refusal",
			env:  map[string]string{"MAILVAULT_INSECURE": "false"},
		},
		{
			name: "MAILVAULT_INSECURE=0 does not lift the refusal",
			env:  map[string]string{"MAILVAULT_INSECURE": "0"},
		},
		{
			name: "MAILVAULT_INSECURE=garbage does not lift the refusal",
			env:  map[string]string{"MAILVAULT_INSECURE": "garbage"},
		},
		{
			name:  "an explicit --insecure=false beats MAILVAULT_INSECURE=true",
			env:   map[string]string{"MAILVAULT_INSECURE": "true"},
			tweak: func(g *globals) { g.insecure = false; setFlag("insecure")(g) },
		},
		{
			name:        "an explicit --insecure=true beats MAILVAULT_INSECURE=false",
			env:         map[string]string{"MAILVAULT_INSECURE": "false"},
			tweak:       func(g *globals) { g.insecure = true; setFlag("insecure")(g) },
			wantAllowed: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			g := newTestGlobalsEnv(t, remote, "k", tt.env, tt.tweak)
			c, err := g.client()

			if tt.wantAllowed {
				require.NoError(t, err)
				assert.NotNil(t, c)
				assert.True(t, g.insecure)
				return
			}
			require.Error(t, err, "the api key must not be sent in the clear to a remote host")
			assert.Contains(t, err.Error(), "plain http")
			assert.False(t, g.insecure)
		})
	}
}

// TestExecute_FalsyInsecureEnvKeepsPlaintextRefused is the same regression at
// the real entry point, so the closure over pflag's Changed is wired too and
// not merely well-shaped in isolation. Only the refusing cases run end to end:
// a lifted refusal would dial a remote host.
func TestExecute_FalsyInsecureEnvKeepsPlaintextRefused(t *testing.T) {
	for _, value := range []string{"false", "0", "no", "garbage"} {
		t.Run("MAILVAULT_INSECURE="+value, func(t *testing.T) {
			code, _, stderr := runEnv(t, map[string]string{"MAILVAULT_INSECURE": value},
				"--api-url", "http://mail.example.com", "--api-key", "k", "whoami")
			assert.Equal(t, 2, code)
			assert.Contains(t, stderr, "plain http")
		})
	}

	t.Run("an explicit --insecure=false beats MAILVAULT_INSECURE=true", func(t *testing.T) {
		code, _, stderr := runEnv(t, map[string]string{"MAILVAULT_INSECURE": "true"},
			"--api-url", "http://mail.example.com", "--api-key", "k", "--insecure=false", "whoami")
		assert.Equal(t, 2, code)
		assert.Contains(t, stderr, "plain http")
	})
}

// TestRootCmd_ReportsExplicitlySetFlags pins the wiring the test above relies
// on: without it flagChanged is nil and the environment silently wins.
func TestRootCmd_ReportsExplicitlySetFlags(t *testing.T) {
	isolateEnv(t, nil)

	g := &globals{stdin: strings.NewReader(""), stdout: io.Discard, stderr: io.Discard}
	root := newRootCmd(g)
	root.SetArgs([]string{"--insecure=false", "version"})
	root.SetOut(io.Discard)
	root.SetErr(io.Discard)
	require.NoError(t, root.Execute())

	require.NotNil(t, g.flagChanged, "resolve cannot tell a set flag from an unset one without this")
	assert.True(t, g.flagChanged("insecure"))
	assert.False(t, g.flagChanged("api-url"))
}

// TestExecute_ArgumentCountViolationsAreUsageErrors covers spec 5.6: a
// command rejected before anything was sent exits 2, whether the complaint
// came from a flag or from cobra's positional-argument validator.
func TestExecute_ArgumentCountViolationsAreUsageErrors(t *testing.T) {
	tests := [][]string{
		{"domain", "show"},
		{"domain", "add"},
		{"addr", "show"},
		{"keys", "revoke"},
		{"version", "extra"},
		{"whoami", "extra"},
	}
	for _, args := range tests {
		t.Run(strings.Join(args, " "), func(t *testing.T) {
			code, stdout, stderr := run(t, append([]string{"--output", "json"}, args...)...)
			assert.Equal(t, 2, code)
			assert.Empty(t, stdout, "stdout carries exactly one JSON value, and this invocation has none")
			assert.Contains(t, stderr, `"error":"usage"`)
		})
	}
}

// TestExecute_UnknownSubcommandInAGroupIsAUsageError pins the same rule for
// the command groups the root already had: a typo must not exit 0, and in
// JSON mode help text must never reach stdout.
func TestExecute_UnknownSubcommandInAGroupIsAUsageError(t *testing.T) {
	for _, group := range []string{"keys", "domain", "addr"} {
		t.Run(group, func(t *testing.T) {
			code, stdout, stderr := run(t, "--output", "json", group, "bogus")
			assert.Equal(t, 2, code)
			assert.Empty(t, stdout, "help text on stdout would break --output json")
			assert.Contains(t, stderr, "unknown command")
			assert.Contains(t, stderr, `"error":"usage"`)
		})
	}
}

// TestExecute_TransportFailureIsRetryable is the end-to-end half of the
// url.Error row in TestExitCodeFor: it fails only if the client stops
// wrapping the transport error, which would silently move every network
// failure from the retryable code to the unexpected one.
func TestExecute_TransportFailureIsRetryable(t *testing.T) {
	// A port that was bound and released: nothing is listening, so the dial
	// is refused immediately rather than reaching the network.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	addr := ln.Addr().String()
	require.NoError(t, ln.Close())

	code, stdout, stderr := run(t, "--api-url", "http://"+addr, "--api-key", "k", "--output", "json", "whoami")

	assert.Equal(t, 7, code, "a transport failure is retryable, which the README's polling loop depends on")
	assert.Empty(t, stdout)
	assert.Contains(t, stderr, `"error":"network"`)
}

func TestErrorMessageFor(t *testing.T) {
	apiErr := &mailvault.Error{StatusCode: 404, Code: mailvault.CodeNotFound, Message: "the requested resource was not found"}
	assert.Equal(t, "the requested resource was not found", errorMessageFor(apiErr),
		"the envelope carries the API's own message, not the Go error string")
	assert.NotContains(t, errorMessageFor(apiErr), "mailvault:")
	assert.Equal(t, "bad", errorMessageFor(usagef("bad")))
	assert.Equal(t, "boom", errorMessageFor(errors.New("boom")))
}

// TestExecute_JSONErrorEnvelopeCarriesTheAPIMessage checks the rendered
// envelope, not just the helper: spec 5.5 documents
// {"error":"<code>","message":"<message>"}, and the message is the server's
// own rather than a restatement of the code and status.
func TestExecute_JSONErrorEnvelopeCarriesTheAPIMessage(t *testing.T) {
	h := newHarness(t)
	h.registerAccount(t)

	code, stdout, stderr := h.run(t, "--output", "json", "domain", "show", "nope.example")
	assert.Equal(t, 4, code)
	assert.Empty(t, stdout)

	var env struct {
		Error   string `json:"error"`
		Message string `json:"message"`
	}
	require.NoError(t, json.Unmarshal([]byte(stderr), &env))
	assert.Equal(t, mailvault.CodeNotFound, env.Error)
	assert.Equal(t, "no such domain: nope.example", env.Message)
	assert.NotContains(t, env.Message, "mailvault:")
	assert.NotContains(t, env.Message, "404")
}

// TestExecute_ConfigErrorHonoursTheOutputEnvironment: the output mode is
// resolved before the config file is read, so a config failure is still
// rendered in the mode the caller asked for.
func TestExecute_ConfigErrorHonoursTheOutputEnvironment(t *testing.T) {
	bad := filepath.Join(t.TempDir(), "bad.json")
	require.NoError(t, os.WriteFile(bad, []byte(`{"api_key":"x"}`), 0o600))
	//nolint:gosec // G302: intentionally testing rejection of a loosely-permissioned file
	require.NoError(t, os.Chmod(bad, 0o644))

	code, stdout, stderr := runEnv(t, map[string]string{"MAILVAULT_OUTPUT": "json", "MAILVAULT_CONFIG": bad}, "whoami")

	assert.Equal(t, 2, code)
	assert.Empty(t, stdout)
	assert.Contains(t, stderr, `"error":"config"`)
	assert.NotContains(t, stderr, "Error: ")
}

// TestExecute_VersionSurvivesAnUnusableConfig: version reads no
// configuration, and it is the command worth having on a broken install.
func TestExecute_VersionSurvivesAnUnusableConfig(t *testing.T) {
	bad := filepath.Join(t.TempDir(), "bad.json")
	require.NoError(t, os.WriteFile(bad, []byte(`{"api_key":"x"}`), 0o600))
	//nolint:gosec // G302: intentionally testing rejection of a loosely-permissioned file
	require.NoError(t, os.Chmod(bad, 0o644))
	env := map[string]string{"MAILVAULT_CONFIG": bad}

	code, stdout, stderr := runEnv(t, env, "version")
	assert.Equal(t, 0, code, stderr)
	assert.Contains(t, stdout, "version:")

	// Any command that does read the config still refuses it.
	code, _, stderr = runEnv(t, env, "whoami")
	assert.Equal(t, 2, code)
	assert.Contains(t, stderr, "readable by other users")
}

// The message can be the server's, or quote what a sender chose.
func TestExecute_TheErrorLineEscapesControlCharacters(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusBadRequest)
		_, _ = io.WriteString(w, `{"error":"validation","message":"bad \u001b[31mname\nError: forged"}`)
	}))
	t.Cleanup(srv.Close)

	code, _, stderr := run(t, "--api-url", srv.URL, "--api-key", "k", "whoami")
	assert.Equal(t, 6, code)
	assert.Equal(t, `Error: bad \x1b[31mname\nError: forged`+"\n", stderr)
}

// The JSON error envelope has to be JSON whatever the message contains. Go's
// %q writes Go escapes, and several of them (\x1b, \a, \U0001f600) are not
// JSON at all, so a caller parsing stderr got a syntax error in place of the
// error it was trying to read. A server message and a usage error that
// quotes the caller's own argument both reach the envelope.
func TestErrorJSONEnvelope_IsValidJSONWhateverTheMessageContains(t *testing.T) {
	messages := map[string]string{
		"an escape sequence": "no \x1b[31mred\x1b[0m domain",
		"a NUL":              "no \x00 domain",
		"a bell":             "no \a domain",
		"quotes and slashes": `no "quoted" \ domain`,
		"non-ASCII text":     "domínio não encontrado: 例え.jp",
		"an astral rune":     "no 😀 domain",
		"line separators":    "no \u2028 and \u2029 domain\nsecond line",
		"markup":             "no <b>&</b> domain",
		// encoding/json leaves these three as they are. A terminal does not:
		// U+009B opens a control sequence on its own, as ESC [ does.
		"a C1 control":      "no \u009b31mred domain",
		"a DEL":             "no \u007f domain",
		"a bidi override":   "no \u202egnp.exe domain",
		"an unassigned one": "no \U000e0001 tag domain",
	}
	for name, message := range messages {
		t.Run("from the server/"+name, func(t *testing.T) {
			h := newHarness(t)
			h.registerAccount(t)
			apiURL := h.proxy(t, func(w http.ResponseWriter, r *http.Request) bool {
				if r.URL.Path != "/v1/domains" {
					return false
				}
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusNotFound)
				_ = json.NewEncoder(w).Encode(map[string]string{"error": "not_found", "message": message})
				return true
			})

			code, stdout, stderr := h.run(t, "--api-url", apiURL, "--output", "json", "domain", "list")

			assert.Equal(t, 4, code)
			assert.Empty(t, stdout)
			var got struct {
				Error   string `json:"error"`
				Message string `json:"message"`
			}
			require.NoError(t, json.Unmarshal([]byte(stderr), &got), "stderr is not JSON: %q", stderr)
			assert.Equal(t, "not_found", got.Error)
			assert.Equal(t, message, got.Message)
			assert.Equal(t, 1, strings.Count(stderr, "\n"), "the envelope is one line: %q", stderr)
			for _, r := range strings.TrimSuffix(stderr, "\n") {
				if !unicode.IsPrint(r) {
					t.Errorf("%U reached stderr unescaped, where a terminal may act on it: %q", r, stderr)
				}
			}
		})
	}

	t.Run("from the caller's own argument", func(t *testing.T) {
		h := newHarness(t)
		setupDomain(t, h)
		const arg = "not\x1ban\x00address"

		code, stdout, stderr := h.run(t, "--output", "json", "addr", "add", arg, "--to", "you@gmail.com")

		assert.Equal(t, 2, code)
		assert.Empty(t, stdout)
		var got struct {
			Error   string `json:"error"`
			Message string `json:"message"`
		}
		require.NoError(t, json.Unmarshal([]byte(stderr), &got), "stderr is not JSON: %q", stderr)
		assert.Equal(t, "usage", got.Error)
		assert.NotEmpty(t, got.Message)
	})
}
