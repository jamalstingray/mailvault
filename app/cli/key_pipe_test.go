package cli

import (
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"testing"

	"github.com/mailvault/mailvault/pkg/mailvault"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// --- a key the server made, and an output nobody reads ---------------------
//
// key_output_test.go breaks the output with a writer that returns an error.
// A pipe whose reader has gone does more than that to a process: writing to
// it raises SIGPIPE, and a Go program that writes to its own stdout or
// stderr that way is ended by the signal, before it can store anything or
// say what happened. Only a real process with a real pipe shows that, so
// these tests run the CLI as one.

// runAsCLIEnv, set in the environment of this test binary, makes it behave
// as the mailvault executable: the same Execute over the same streams that
// cmd/mailvault runs.
const runAsCLIEnv = "MAILVAULT_TEST_RUN_AS_CLI"

func TestMain(m *testing.M) {
	if os.Getenv(runAsCLIEnv) == "1" {
		os.Exit(Execute(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
	}
	os.Exit(m.Run())
}

// process is the CLI as a process of its own, reading the harness's config
// and nothing of the developer's.
func (h *harness) process(t *testing.T, args ...string) *exec.Cmd {
	t.Helper()
	exe, err := os.Executable()
	require.NoError(t, err)
	cmd := exec.Command(exe, args...) //nolint:gosec // G204: this test binary, with this test's arguments
	cmd.Env = []string{runAsCLIEnv + "=1", "XDG_CONFIG_HOME=" + h.configDir, "HOME=" + h.configDir}
	return cmd
}

// closedPipe is the writing end of a pipe whose reader has already gone:
// what a command's stdout is in `mailvault register | head -0`.
func closedPipe(t *testing.T) *os.File {
	t.Helper()
	r, w, err := os.Pipe()
	require.NoError(t, err)
	require.NoError(t, r.Close())
	t.Cleanup(func() { _ = w.Close() })
	return w
}

// fullDevice is /dev/full, where it exists: every write to it fails with
// "no space left on device", as a redirect to a full disk does.
func fullDevice(t *testing.T) *os.File {
	t.Helper()
	f, err := os.OpenFile("/dev/full", os.O_WRONLY, 0)
	if err != nil {
		t.Skipf("no /dev/full on this system: %v", err)
	}
	t.Cleanup(func() { _ = f.Close() })
	return f
}

// exitCodeOf is the code the process exited with. A process a signal ended
// has none, and the test says which signal it was.
func exitCodeOf(t *testing.T, err error) int {
	t.Helper()
	if err == nil {
		return exitOK
	}
	var exit *exec.ExitError
	require.ErrorAs(t, err, &exit)
	require.True(t, exit.Exited(), "the command must exit with a code of its own, and it was ended instead: %s", exit.ProcessState)
	return exit.ExitCode()
}

func TestRegisterCommand_KeepsTheKeyWhenNobodyReadsItsOutput(t *testing.T) {
	outputs := map[string]func(*testing.T) *os.File{
		"closed pipe": closedPipe,
		"full device": fullDevice,
	}
	for name, output := range outputs {
		for _, mode := range []string{"text", "json"} {
			t.Run(name+"/"+mode, func(t *testing.T) {
				h := newHarness(t)

				cmd := h.process(t, "--api-url", h.srv.URL, "--output", mode, "register", "--email", "a@example.com")
				cmd.Stdout = output(t)
				var stderr bytes.Buffer
				cmd.Stderr = &stderr
				code := exitCodeOf(t, cmd.Run())

				key := h.store.RegistrationKey("a@example.com")
				require.NotEmpty(t, key, "the account was created")
				assert.Equal(t, exitFailure, code, "the caller did not get its output, and is told")
				assert.Contains(t, stderr.String(), "the account was created")
				assert.Contains(t, stderr.String(), "Do not register again")
				assert.NotContains(t, stderr.String(), key, "the key is never written to stderr to make up for stdout")

				// The account is usable: the key was stored before anything
				// was written, and the next command signs in with it.
				cfg, err := LoadConfig(h.configPath())
				require.NoError(t, err)
				assert.Equal(t, key, cfg.APIKey)
				code, stdout, errOut := h.run(t, "--output", "json", "whoami")
				require.Equal(t, exitOK, code, errOut)
				var who struct{ User mailvault.User }
				require.NoError(t, json.Unmarshal([]byte(stdout), &who))
				assert.Equal(t, "a@example.com", who.User.Email)
			})
		}
	}
}

// `mailvault register 2>&1 | head -0`: neither stream has a reader, so there
// is nobody to tell. The key is stored all the same, and the exit code still
// says the output was not delivered.
func TestRegisterCommand_KeepsTheKeyWhenNeitherStreamHasAReader(t *testing.T) {
	h := newHarness(t)

	cmd := h.process(t, "--api-url", h.srv.URL, "register", "--email", "a@example.com")
	cmd.Stdout = closedPipe(t)
	cmd.Stderr = closedPipe(t)
	code := exitCodeOf(t, cmd.Run())

	assert.Equal(t, exitFailure, code)
	key := h.store.RegistrationKey("a@example.com")
	require.NotEmpty(t, key)
	cfg, err := LoadConfig(h.configPath())
	require.NoError(t, err)
	assert.Equal(t, key, cfg.APIKey)
}

// keys new stores nothing, so a key nobody read is a key nobody has. The
// command lives long enough to say which one that is.
func TestKeysNew_NamesTheKeyNobodyRead(t *testing.T) {
	for _, mode := range []string{"text", "json"} {
		t.Run(mode, func(t *testing.T) {
			h := newHarness(t)
			h.registerAccount(t)

			cmd := h.process(t, "--output", mode, "keys", "new", "ci")
			cmd.Stdout = closedPipe(t)
			var stderr bytes.Buffer
			cmd.Stderr = &stderr
			code := exitCodeOf(t, cmd.Run())

			assert.Equal(t, exitFailure, code)
			keys, err := h.client(t).ListKeys(t.Context())
			require.NoError(t, err)
			require.Len(t, keys, 2, "the key was created")
			var created string
			for _, k := range keys {
				if k.Name == "ci" {
					created = k.ID
				}
			}
			require.NotEmpty(t, created)
			assert.Contains(t, stderr.String(), "could not be written to the output")
			assert.Contains(t, stderr.String(), "mailvault keys revoke "+created)
			assert.NotContains(t, stderr.String(), "mv_", "no key is written to stderr")
		})
	}
}

// A listing is not a key: a reader that has seen enough ends it quietly, as
// it ends any other command in a pipeline, and nothing here changes that.
func TestListing_IsStillEndedByAClosedPipe(t *testing.T) {
	h := newHarness(t)
	h.registerAccount(t)

	cmd := h.process(t, "keys", "list")
	cmd.Stdout = closedPipe(t)
	err := cmd.Run()

	var exit *exec.ExitError
	require.ErrorAs(t, err, &exit)
	assert.False(t, exit.Exited(), "ended by SIGPIPE, the way `mailvault keys list | head -0` ends: %s", exit.ProcessState)
}
