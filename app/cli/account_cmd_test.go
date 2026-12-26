package cli

import (
	"bytes"
	"encoding/json"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/mailvault/mailvault/internal/apitest"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// harness runs the CLI against an in-memory server built on the real API
// router, with a config directory of its own that persists across runs in one
// test — so `login` in one call is visible to the next, as it is in a shell.
type harness struct {
	srv       *httptest.Server
	store     *apitest.Store
	configDir string
}

func newHarness(t *testing.T) *harness {
	t.Helper()
	return newHarnessWithConfig(t, apitest.Config{})
}

func newHarnessWithConfig(t *testing.T, cfg apitest.Config) *harness {
	t.Helper()
	srv, store := apitest.New(cfg)
	t.Cleanup(srv.Close)
	return &harness{srv: srv, store: store, configDir: t.TempDir()}
}

func newHarnessWithInbox(t *testing.T, ic apitest.InboxConfig) *harness {
	t.Helper()
	srv, store := apitest.NewWith(apitest.Config{}, ic)
	t.Cleanup(srv.Close)
	return &harness{srv: srv, store: store, configDir: t.TempDir()}
}

func (h *harness) runStdin(t *testing.T, stdin string, args ...string) (int, string, string) {
	t.Helper()
	t.Setenv("XDG_CONFIG_HOME", h.configDir)
	t.Setenv("MAILVAULT_CONFIG", "")
	t.Setenv("MAILVAULT_API_URL", "")
	t.Setenv("MAILVAULT_API_KEY", "")
	t.Setenv("MAILVAULT_OUTPUT", "")
	t.Setenv("MAILVAULT_INSECURE", "")
	t.Setenv("MAILVAULT_INBOX_IDENTITY", "")

	var stdout, stderr bytes.Buffer
	code := Execute(args, strings.NewReader(stdin), &stdout, &stderr)
	return code, stdout.String(), stderr.String()
}

func (h *harness) run(t *testing.T, args ...string) (int, string, string) {
	t.Helper()
	return h.runStdin(t, "", args...)
}

// configPath is where the harness's config file lives, matching
// DefaultConfigPath under XDG_CONFIG_HOME=h.configDir.
func (h *harness) configPath() string {
	return filepath.Join(h.configDir, "mailvault", "config.json")
}

// registerAccount registers an account and returns its API key, leaving it
// stored in the harness config so later commands authenticate on their own.
func (h *harness) registerAccount(t *testing.T) string {
	t.Helper()
	code, stdout, stderr := h.run(t, "--api-url", h.srv.URL, "--output", "json", "register", "--email", "a@example.com")
	require.Equal(t, 0, code, stderr)

	var out struct {
		APIKey string `json:"api_key"`
	}
	require.NoError(t, json.Unmarshal([]byte(stdout), &out))
	require.NotEmpty(t, out.APIKey)
	return out.APIKey
}

func TestRegisterCommand_StoresTheKeyAndPrintsItOnce(t *testing.T) {
	h := newHarness(t)

	code, stdout, stderr := h.run(t, "--api-url", h.srv.URL, "register", "--email", "a@example.com")
	require.Equal(t, 0, code, stderr)

	key := h.store.RegistrationKey("a@example.com")
	require.NotEmpty(t, key)
	assert.Contains(t, stdout, key, "the plaintext key is the payload and belongs on stdout")
	assert.Contains(t, stderr, "shown once")

	// The key was stored, so the next command authenticates with no flags.
	code, stdout, stderr = h.run(t, "whoami")
	require.Equal(t, 0, code, stderr)
	assert.Contains(t, stdout, "a@example.com")
}

func TestRegisterCommand_RequiresAnEmail(t *testing.T) {
	h := newHarness(t)
	code, _, stderr := h.run(t, "--api-url", h.srv.URL, "register")
	assert.Equal(t, 2, code)
	assert.Contains(t, stderr, "--email is required")
}

func TestRegisterCommand_DuplicateEmailExitsConflict(t *testing.T) {
	h := newHarness(t)
	h.registerAccount(t)

	code, _, stderr := h.run(t, "--api-url", h.srv.URL, "register", "--email", "a@example.com")
	assert.Equal(t, 5, code)
	assert.Contains(t, stderr, "already registered")
}

func TestRegisterCommand_SendsTheRegistrationToken(t *testing.T) {
	h := newHarnessWithConfig(t, apitest.Config{RegistrationToken: "let-me-in"})

	code, _, _ := h.run(t, "--api-url", h.srv.URL, "register", "--email", "a@example.com")
	assert.Equal(t, 3, code, "a rejected registration token is an authorization failure")

	code, _, stderr := h.run(t, "--api-url", h.srv.URL, "register", "--email", "a@example.com", "--token", "let-me-in")
	assert.Equal(t, 0, code, stderr)
}

func TestLoginCommand_ValidatesBeforeStoring(t *testing.T) {
	h := newHarness(t)
	key := h.registerAccount(t)

	// A bad key must not be written to the config.
	code, _, stderr := h.run(t, "--api-url", h.srv.URL, "login", "--api-key", "not-a-key")
	assert.Equal(t, 3, code)
	assert.Contains(t, stderr, "API key")

	cfg, err := LoadConfig(h.configPath())
	require.NoError(t, err)
	assert.Equal(t, key, cfg.APIKey, "the rejected key must not have overwritten the good one on disk")

	code, _, stderr = h.run(t, "--api-url", h.srv.URL, "login", "--api-key", key)
	require.Equal(t, 0, code, stderr)

	code, stdout, stderr := h.run(t, "whoami")
	require.Equal(t, 0, code, stderr)
	assert.Contains(t, stdout, "a@example.com")
}

func TestLoginCommand_ReadsTheKeyFromStdin(t *testing.T) {
	h := newHarness(t)
	key := h.registerAccount(t)

	code, _, stderr := h.runStdin(t, key+"\n", "--api-url", h.srv.URL, "login")
	require.Equal(t, 0, code, stderr)

	code, stdout, _ := h.run(t, "whoami")
	assert.Equal(t, 0, code)
	assert.Contains(t, stdout, "a@example.com")
}

func TestLogoutCommand_ClearsTheKeyAndSaysItIsNotRevoked(t *testing.T) {
	h := newHarness(t)
	h.registerAccount(t)

	code, _, stderr := h.run(t, "logout")
	require.Equal(t, 0, code, stderr)
	assert.Contains(t, stderr, "still valid")
	assert.Contains(t, stderr, "keys revoke")

	code, _, _ = h.run(t, "whoami")
	assert.Equal(t, 3, code, "with no stored key, an authenticated command must fail as unauthenticated")
}

func TestWhoamiCommand_JSON(t *testing.T) {
	h := newHarness(t)
	h.registerAccount(t)

	code, stdout, stderr := h.run(t, "--output", "json", "whoami")
	require.Equal(t, 0, code, stderr)

	var out struct {
		User struct{ ID, Email string }
	}
	require.NoError(t, json.Unmarshal([]byte(stdout), &out))
	assert.Equal(t, "a@example.com", out.User.Email)
	assert.NotEmpty(t, out.User.ID)
}

func TestKeysCommands_ListCreateRevoke(t *testing.T) {
	h := newHarness(t)
	h.registerAccount(t)

	code, stdout, stderr := h.run(t, "keys", "new", "ci")
	require.Equal(t, 0, code, stderr)
	assert.Contains(t, stderr, "shown once")
	newKey := strings.TrimSpace(lastNonEmptyLine(stdout))
	require.NotEmpty(t, newKey)

	code, stdout, stderr = h.run(t, "--output", "json", "keys", "list")
	require.Equal(t, 0, code, stderr)
	var keys []struct {
		ID, Name string
		APIKey   string `json:"api_key"`
	}
	require.NoError(t, json.Unmarshal([]byte(stdout), &keys))
	require.Len(t, keys, 2)
	for _, k := range keys {
		assert.Empty(t, k.APIKey, "a listing must never carry plaintext")
	}

	var ciID string
	for _, k := range keys {
		if k.Name == "ci" {
			ciID = k.ID
		}
	}
	require.NotEmpty(t, ciID)

	code, _, stderr = h.run(t, "keys", "revoke", ciID)
	require.Equal(t, 0, code, stderr)

	code, stdout, _ = h.run(t, "--output", "json", "keys", "list")
	require.Equal(t, 0, code)
	require.NoError(t, json.Unmarshal([]byte(stdout), &keys))
	assert.Len(t, keys, 1)
}

func TestKeysRevoke_UnknownIDIsNotFound(t *testing.T) {
	h := newHarness(t)
	h.registerAccount(t)

	code, _, _ := h.run(t, "keys", "revoke", "33333333-3333-3333-3333-333333333333")
	assert.Equal(t, 4, code)
}

func TestKeysList_TextModeShowsAHeader(t *testing.T) {
	h := newHarness(t)
	h.registerAccount(t)

	code, stdout, stderr := h.run(t, "keys", "list")
	require.Equal(t, 0, code, stderr)
	assert.Contains(t, stdout, "ID")
	assert.Contains(t, stdout, "NAME")
	assert.Contains(t, stdout, "default")
}

// lastNonEmptyLine returns the final non-blank line of s.
func lastNonEmptyLine(s string) string {
	lines := strings.Split(strings.TrimSpace(s), "\n")
	for i := len(lines) - 1; i >= 0; i-- {
		if strings.TrimSpace(lines[i]) != "" {
			return lines[i]
		}
	}
	return ""
}

// TestRegisterCommand_PrintsTheKeyEvenWhenItCannotBeStored covers the one
// unrecoverable failure this command has. The server mints the plaintext key
// exactly once; if the config write then fails - a read-only filesystem, an
// unwritable HOME, a full disk - the account exists and its email is taken,
// so a key that was never printed is gone for good. The key must be on stdout
// before the save is attempted, and the exit code must still report the
// failure.
func TestRegisterCommand_PrintsTheKeyEvenWhenItCannotBeStored(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("unix directory permissions do not carry this meaning on windows")
	}
	if os.Geteuid() == 0 {
		t.Skip("root bypasses directory permission checks")
	}

	// r-x: the missing config reads as empty, but nothing new can be created
	// there, so the save fails after the account has been made.
	unwritable := func(t *testing.T) string {
		t.Helper()
		dir := t.TempDir()
		//nolint:gosec // G302: intentionally restricting the directory for this test
		require.NoError(t, os.Chmod(dir, 0o500))
		//nolint:gosec // G302: test cleanup
		t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })
		return filepath.Join(dir, "config.json")
	}

	t.Run("text mode", func(t *testing.T) {
		h := newHarness(t)
		code, stdout, stderr := h.run(t,
			"--api-url", h.srv.URL, "--config", unwritable(t),
			"register", "--email", "a@example.com")

		key := h.store.RegistrationKey("a@example.com")
		require.NotEmpty(t, key, "the account was created, so the key exists on the server side")
		assert.Contains(t, stdout, key, "the only copy of the key must reach stdout before the save is attempted")
		assert.Equal(t, 2, code, "the failed save is still reported through the exit code")
		assert.Contains(t, stderr, "could not be saved")
		assert.Contains(t, stderr, "Store it yourself")
		assert.NotContains(t, stderr, "Stored in", "nothing was stored")
	})

	t.Run("json mode", func(t *testing.T) {
		h := newHarness(t)
		code, stdout, stderr := h.run(t,
			"--api-url", h.srv.URL, "--config", unwritable(t), "--output", "json",
			"register", "--email", "b@example.com")

		assert.Equal(t, 2, code)
		var out struct {
			APIKey string `json:"api_key"`
		}
		require.NoError(t, json.Unmarshal([]byte(stdout), &out), "stdout: %q", stdout)
		assert.Equal(t, h.store.RegistrationKey("b@example.com"), out.APIKey)
		assert.Contains(t, stderr, "could not be saved")
	})
}

// TestRegisterCommand_LabelsTheEmailAsWhoamiDoes: the same datum carries the
// same label wherever it is printed.
func TestRegisterCommand_LabelsTheEmailAsWhoamiDoes(t *testing.T) {
	h := newHarness(t)

	code, stdout, stderr := h.run(t, "--api-url", h.srv.URL, "register", "--email", "a@example.com")
	require.Equal(t, 0, code, stderr)
	assert.Contains(t, stdout, "email:")
	assert.NotContains(t, stdout, "account:")

	code, whoami, stderr := h.run(t, "whoami")
	require.Equal(t, 0, code, stderr)
	assert.Contains(t, whoami, "email:")
}

// onlyKeyID returns the id of the account's single key.
func (h *harness) onlyKeyID(t *testing.T) string {
	t.Helper()
	code, stdout, stderr := h.run(t, "--output", "json", "keys", "list")
	require.Equal(t, 0, code, stderr)
	var keys []struct{ ID string }
	require.NoError(t, json.Unmarshal([]byte(stdout), &keys))
	require.Len(t, keys, 1)
	return keys[0].ID
}

// Revoking the last key locks the account for good, so a script has to say
// that it means to: with no terminal to ask on, the command refuses, names
// --force, and leaves the key working.
func TestKeysRevoke_TheLastKeyIsNotRevokedWithoutForce(t *testing.T) {
	h := newHarness(t)
	h.registerAccount(t)
	id := h.onlyKeyID(t)

	code, _, stderr := h.run(t, "keys", "revoke", id)
	require.Equal(t, 2, code, stderr)
	assert.Contains(t, stderr, "last key")
	assert.Contains(t, stderr, "--force")

	code, _, stderr = h.run(t, "whoami")
	assert.Equal(t, 0, code, "the key still works: %s", stderr)
}

func TestKeysRevoke_ForceRevokesTheLastKey(t *testing.T) {
	h := newHarness(t)
	h.registerAccount(t)
	id := h.onlyKeyID(t)

	code, _, stderr := h.run(t, "keys", "revoke", id, "--force")
	require.Equal(t, 0, code, stderr)
	assert.Contains(t, stderr, "no key left", "the command says what state the account is in now")

	code, _, _ = h.run(t, "whoami")
	assert.Equal(t, 3, code, "the revoked key is refused")
}

// --force is only about the last key: a key that has a sibling is revoked
// without it, as before, and the command does not claim the account is locked.
func TestKeysRevoke_AKeyThatIsNotTheLastNeedsNoForce(t *testing.T) {
	h := newHarness(t)
	h.registerAccount(t)
	id := h.onlyKeyID(t)
	code, _, stderr := h.run(t, "keys", "new", "ci")
	require.Equal(t, 0, code, stderr)

	code, _, stderr = h.run(t, "keys", "revoke", id)
	require.Equal(t, 0, code, stderr)
	assert.NotContains(t, stderr, "no key left")
}
