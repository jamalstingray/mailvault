package cli

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/mailvault/mailvault/pkg/mailvault/inboxcrypt"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

var keyTime = time.Date(2026, 9, 7, 10, 0, 0, 0, time.UTC)

// keyGlobals returns globals whose config directory is a fresh temp one, with
// no identity inherited from the developer's environment.
func keyGlobals(t *testing.T) *globals {
	t.Helper()
	t.Setenv(inboxIdentityEnv, "")
	return &globals{configPath: filepath.Join(t.TempDir(), "mailvault", "config.json")}
}

// writeIdentity writes a fresh identity file at path and returns the identity.
func writeIdentity(t *testing.T, path string) string {
	t.Helper()
	identity, recipient, err := inboxcrypt.NewIdentity()
	require.NoError(t, err)
	require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o700))
	require.NoError(t, os.WriteFile(path, inboxcrypt.FormatIdentityFile(identity, recipient, keyTime), 0o600))
	return identity
}

func TestValidInboxName(t *testing.T) {
	for _, name := range []string{"a", "main", "A-z_0-9", strings.Repeat("a", 64)} {
		assert.True(t, validInboxName(name), "%q", name)
	}
	for _, name := range []string{"", ".", "..", "../x", "a/b", `a\b`, "a b", "a\x00b", "é", "main\n", strings.Repeat("a", 65)} {
		assert.False(t, validInboxName(name), "%q", name)
	}
}

func TestEnsureInboxKey_WritesAnOwnerOnlyAgeIdentityFile(t *testing.T) {
	g := keyGlobals(t)

	recipient, created, err := ensureInboxKey(g, "main", keyTime)
	require.NoError(t, err)
	assert.True(t, created)

	path := inboxKeyPath(g, "main")
	assert.Equal(t, filepath.Join(filepath.Dir(g.configPath), "inboxes", "main.key"), path)

	if runtime.GOOS != "windows" {
		info, err := os.Stat(path)
		require.NoError(t, err)
		assert.Equal(t, os.FileMode(0o600), info.Mode().Perm())
		dir, err := os.Stat(filepath.Dir(path))
		require.NoError(t, err)
		assert.Equal(t, os.FileMode(0o700), dir.Mode().Perm())
	}

	data, err := os.ReadFile(path) //nolint:gosec // G304: a path under the test's temp directory
	require.NoError(t, err)
	identity, err := inboxcrypt.ParseIdentityFile(data)
	require.NoError(t, err)
	got, err := inboxcrypt.Recipient(identity)
	require.NoError(t, err)
	assert.Equal(t, recipient, got)
}

func TestEnsureInboxKey_ReusesAnExistingKey(t *testing.T) {
	g := keyGlobals(t)
	first, _, err := ensureInboxKey(g, "main", keyTime)
	require.NoError(t, err)
	before, err := os.ReadFile(inboxKeyPath(g, "main"))
	require.NoError(t, err)

	second, created, err := ensureInboxKey(g, "main", keyTime.Add(time.Hour))
	require.NoError(t, err)
	assert.False(t, created)
	assert.Equal(t, first, second)
	after, err := os.ReadFile(inboxKeyPath(g, "main"))
	require.NoError(t, err)
	assert.Equal(t, before, after)
}

// A file that is there but unreadable as a key is left alone: it may be the
// only copy of something.
func TestEnsureInboxKey_NeverOverwritesAFileItCannotParse(t *testing.T) {
	g := keyGlobals(t)
	path := inboxKeyPath(g, "main")
	require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o700))
	require.NoError(t, os.WriteFile(path, []byte("AGE-SECRET-KEY-1BROKEN\n"), 0o600))

	_, _, err := ensureInboxKey(g, "main", keyTime)
	require.Error(t, err)
	assert.Equal(t, exitUsage, exitCodeFor(err))
	assert.NotContains(t, err.Error(), "AGE-SECRET-KEY")

	data, err := os.ReadFile(path) //nolint:gosec // G304: a path under the test's temp directory
	require.NoError(t, err)
	assert.Equal(t, "AGE-SECRET-KEY-1BROKEN\n", string(data))
}

func TestEnsureInboxKey_RefusesANameThatIsNotFileSafe(t *testing.T) {
	g := keyGlobals(t)
	for _, name := range []string{"../x", "a/b", ".", "", "a\x00b"} {
		_, _, err := ensureInboxKey(g, name, keyTime)
		assert.Equal(t, exitUsage, exitCodeFor(err), "%q", name)
		_, err = loadIdentity(g, "", name)
		assert.Equal(t, exitUsage, exitCodeFor(err), "%q", name)
	}
	assert.NoDirExists(t, filepath.Dir(g.configPath), "nothing may be created for a refused name")
}

func TestLoadIdentity_Order(t *testing.T) {
	g := keyGlobals(t)
	fromFile := writeIdentity(t, inboxKeyPath(g, "main"))
	flagPath := filepath.Join(t.TempDir(), "other.key")
	fromFlag := writeIdentity(t, flagPath)
	fromEnv, _, err := inboxcrypt.NewIdentity()
	require.NoError(t, err)

	got, err := loadIdentity(g, "", "main")
	require.NoError(t, err)
	assert.Equal(t, fromFile, got)

	t.Setenv(inboxIdentityEnv, fromEnv)
	got, err = loadIdentity(g, "", "main")
	require.NoError(t, err)
	assert.Equal(t, fromEnv, got)

	got, err = loadIdentity(g, flagPath, "main")
	require.NoError(t, err)
	assert.Equal(t, fromFlag, got)
}

func TestLoadIdentity_AnUnusableSourceIsNotSkipped(t *testing.T) {
	g := keyGlobals(t)
	writeIdentity(t, inboxKeyPath(g, "main"))

	_, err := loadIdentity(g, filepath.Join(t.TempDir(), "absent.key"), "main")
	assert.Equal(t, exitUsage, exitCodeFor(err))

	t.Setenv(inboxIdentityEnv, "AGE-SECRET-KEY-1NOTAKEY")
	_, err = loadIdentity(g, "", "main")
	require.Error(t, err)
	assert.Equal(t, exitUsage, exitCodeFor(err))
	assert.Contains(t, err.Error(), inboxIdentityEnv)
	assert.NotContains(t, err.Error(), "NOTAKEY")
}

func TestLoadIdentity_RefusesAKeyFileOthersCanRead(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("windows has no unix permission bits")
	}
	g := keyGlobals(t)
	path := inboxKeyPath(g, "main")
	writeIdentity(t, path)
	require.NoError(t, os.Chmod(path, 0o644)) //nolint:gosec // G302: the wide mode is what is under test

	_, err := loadIdentity(g, "", "main")
	require.Error(t, err)
	assert.Equal(t, exitUsage, exitCodeFor(err))
	assert.Equal(t, "config", errorCodeFor(err))
	assert.Contains(t, err.Error(), "chmod 600")

	_, _, err = ensureInboxKey(g, "main", keyTime)
	assert.Equal(t, "config", errorCodeFor(err))
}

func TestLoadIdentity_NothingUsableIsAUsageErrorNamingAllThreePlaces(t *testing.T) {
	g := keyGlobals(t)

	_, err := loadIdentity(g, "", "main")
	require.Error(t, err)
	assert.Equal(t, exitUsage, exitCodeFor(err))
	assert.Equal(t, "usage", errorCodeFor(err))
	assert.Contains(t, err.Error(), "--identity")
	assert.Contains(t, err.Error(), inboxIdentityEnv)
	assert.Contains(t, err.Error(), inboxKeyPath(g, "main"))
}
