package cli

import (
	"bytes"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"

	"github.com/mailvault/mailvault/pkg/mailvault"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// --- a key the server made, and an output that cannot be written -----------
//
// The server shows a new key once. The command that asked for it has two
// places to put it, its output and (for register) the config file, and the
// account or key exists on the server whether or not either works. These
// tests break the output, as a redirect to a full disk or a closed pipe
// does, and check that what can still be saved is saved, that the failure
// is reported, and that the key is never written to stderr instead.

// fullDisk is an output that takes nothing, the way /dev/full does.
type fullDisk struct{}

func (fullDisk) Write([]byte) (int, error) { return 0, syscall.ENOSPC }

// runTo is run with the command's stdout replaced.
func (h *harness) runTo(t *testing.T, stdout io.Writer, args ...string) (code int, stderr string) {
	t.Helper()
	t.Setenv("XDG_CONFIG_HOME", h.configDir)
	for _, name := range []string{
		"MAILVAULT_CONFIG", "MAILVAULT_API_URL", "MAILVAULT_API_KEY", "MAILVAULT_OUTPUT",
		"MAILVAULT_INSECURE", "MAILVAULT_INBOX_IDENTITY",
	} {
		t.Setenv(name, "")
	}
	var errBuf bytes.Buffer
	code = Execute(args, strings.NewReader(""), stdout, &errBuf)
	return code, errBuf.String()
}

func TestRegisterCommand_StoresTheKeyEvenWhenItCannotBePrinted(t *testing.T) {
	for _, mode := range []string{"text", "json"} {
		t.Run(mode, func(t *testing.T) {
			h := newHarness(t)

			code, stderr := h.runTo(t, fullDisk{},
				"--api-url", h.srv.URL, "--output", mode, "register", "--email", "a@example.com")

			key := h.store.RegistrationKey("a@example.com")
			require.NotEmpty(t, key, "the account was created before the output failed")
			assert.Equal(t, exitFailure, code, "the caller did not get its output, and is told")
			assert.Contains(t, stderr, "could not be written to the output")
			assert.Contains(t, stderr, "Do not register again")
			assert.NotContains(t, stderr, key, "the key is never written to stderr to make up for stdout")

			// The key was stored all the same: the next command signs in.
			cfg, err := LoadConfig(h.configPath())
			require.NoError(t, err)
			assert.Equal(t, key, cfg.APIKey)
			code, stdout, stderr := h.run(t, "--output", "json", "whoami")
			require.Equal(t, exitOK, code, stderr)
			var who struct{ User mailvault.User }
			require.NoError(t, json.Unmarshal([]byte(stdout), &who))
			assert.Equal(t, "a@example.com", who.User.Email)
		})
	}
}

// Neither copy could be made. The key is gone, the email is taken, and the
// one thing left to say is who can issue another.
func TestRegisterCommand_SaysHowToRecoverAKeyItCouldNeitherPrintNorStore(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("unix directory permissions do not carry this meaning on windows")
	}
	if os.Geteuid() == 0 {
		t.Skip("root bypasses directory permission checks")
	}
	h := newHarness(t)
	dir := t.TempDir()
	//nolint:gosec // G302: intentionally restricting the directory for this test
	require.NoError(t, os.Chmod(dir, 0o500))
	//nolint:gosec // G302: test cleanup
	t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })

	code, stderr := h.runTo(t, fullDisk{},
		"--api-url", h.srv.URL, "--config", filepath.Join(dir, "config.json"),
		"register", "--email", "a@example.com")

	key := h.store.RegistrationKey("a@example.com")
	require.NotEmpty(t, key)
	assert.NotEqual(t, exitOK, code)
	assert.Contains(t, stderr, "its API key is lost")
	assert.Contains(t, stderr, "mailvaultd issue-key a@example.com")
	assert.NotContains(t, stderr, key)
}

// keys new stores nothing: its output is the only copy. A key that could
// not be written is still a key on the account, and the command says which
// one to revoke.
func TestKeysNew_ReportsAKeyItCouldNotPrint(t *testing.T) {
	for _, mode := range []string{"text", "json"} {
		t.Run(mode, func(t *testing.T) {
			h := newHarness(t)
			h.registerAccount(t)

			code, stderr := h.runTo(t, fullDisk{}, "--output", mode, "keys", "new", "ci")

			assert.Equal(t, exitFailure, code)
			keys, err := h.client(t).ListKeys(t.Context())
			require.NoError(t, err)
			require.Len(t, keys, 2, "the key was created before the output failed")
			var created string
			for _, k := range keys {
				if k.Name == "ci" {
					created = k.ID
				}
			}
			require.NotEmpty(t, created)
			assert.Contains(t, stderr, "could not be written to the output")
			assert.Contains(t, stderr, "mailvault keys revoke "+created)
			assert.NotContains(t, stderr, "mv_", "no key is written to stderr")
		})
	}
}

// firstWrite runs a check the first time the output is written to.
type firstWrite struct {
	out   bytes.Buffer
	check func()
	done  bool
}

func (w *firstWrite) Write(p []byte) (int, error) {
	if !w.done {
		w.done = true
		w.check()
	}
	return w.out.Write(p)
}

// The order is the guarantee: whatever ends the command once it starts to
// write, a reader that has gone or a terminal that was closed, the key is
// already in the config file.
func TestRegisterCommand_StoresTheKeyBeforeItWritesAnything(t *testing.T) {
	for _, mode := range []string{"text", "json"} {
		t.Run(mode, func(t *testing.T) {
			h := newHarness(t)
			var stored string
			stdout := &firstWrite{check: func() {
				if cfg, err := LoadConfig(h.configPath()); err == nil {
					stored = cfg.APIKey
				}
			}}

			code, stderr := h.runTo(t, stdout,
				"--api-url", h.srv.URL, "--output", mode, "register", "--email", "a@example.com")

			require.Equal(t, exitOK, code, stderr)
			key := h.store.RegistrationKey("a@example.com")
			require.NotEmpty(t, key)
			assert.Contains(t, stdout.out.String(), key)
			assert.Equal(t, key, stored, "the key was in the config file when the first byte of output was written")
		})
	}
}

// A second register is what somebody runs after a first one that seemed to
// fail. It is a conflict, exit 5, and it says the account is there and how
// to get back into it.
func TestRegisterCommand_SaysTheAccountExistsAndHowToReachIt(t *testing.T) {
	h := newHarness(t)
	h.registerAccount(t)

	code, stdout, stderr := h.run(t, "--api-url", h.srv.URL, "register", "--email", "a@example.com")

	assert.Equal(t, exitConflict, code)
	assert.Empty(t, stdout)
	assert.Contains(t, stderr, "An account for a@example.com already exists on this server")
	assert.Contains(t, stderr, "mailvault whoami")
	assert.Contains(t, stderr, "mailvaultd issue-key a@example.com")
}
