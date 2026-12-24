package cli

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestDefaultConfigPath_PrefersXDG(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", "/tmp/xdg")
	t.Setenv("HOME", "/home/nobody")

	path, err := DefaultConfigPath()
	require.NoError(t, err)
	assert.Equal(t, filepath.Join("/tmp/xdg", "mailvault", "config.json"), path)
}

func TestDefaultConfigPath_FallsBackToHome(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", "")
	t.Setenv("HOME", "/home/nobody")

	path, err := DefaultConfigPath()
	require.NoError(t, err)
	assert.Equal(t, filepath.Join("/home/nobody", ".config", "mailvault", "config.json"), path)
}

func TestSaveConfig_CreatesA0600FileInA0700Directory(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("unix permission bits do not carry this meaning on windows")
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "mailvault", "config.json")

	require.NoError(t, SaveConfig(path, Config{APIURL: "https://example.com", APIKey: "mv_secret"}))

	fi, err := os.Stat(path)
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o600), fi.Mode().Perm(), "a config file holding a usable credential must not be readable by other users")

	di, err := os.Stat(filepath.Dir(path))
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o700), di.Mode().Perm())
}

func TestLoadConfig_RoundTrips(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.json")
	want := Config{APIURL: "https://example.com", APIKey: "mv_secret"}
	require.NoError(t, SaveConfig(path, want))

	got, err := LoadConfig(path)
	require.NoError(t, err)
	assert.Equal(t, want, got)
}

func TestLoadConfig_MissingFileIsNotAnError(t *testing.T) {
	got, err := LoadConfig(filepath.Join(t.TempDir(), "absent.json"))
	require.NoError(t, err)
	assert.Equal(t, Config{}, got, "an absent config is empty, not a failure: flags or env may supply everything")
}

// TestLoadConfig_RefusesALooselyPermissionedFile is the load-bearing security
// test for this file: the config holds a usable credential, and a mode drift
// that exposes it to other local users must be loud, not silent.
func TestLoadConfig_RefusesALooselyPermissionedFile(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("unix permission bits do not carry this meaning on windows")
	}
	for _, mode := range []os.FileMode{0o644, 0o640, 0o604, 0o660, 0o666} {
		t.Run(mode.String(), func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "config.json")
			require.NoError(t, os.WriteFile(path, []byte(`{"api_key":"mv_secret"}`), 0o600))
			require.NoError(t, os.Chmod(path, mode))

			_, err := LoadConfig(path)
			require.Error(t, err)
			assert.Contains(t, err.Error(), "chmod 600")
			assert.Contains(t, err.Error(), path)
			assert.NotContains(t, err.Error(), "mv_secret", "the error must not quote the credential it is protecting")
		})
	}
}

func TestLoadConfig_AcceptsAnOwnerOnlyFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.json")
	require.NoError(t, os.WriteFile(path, []byte(`{"api_key":"mv_secret"}`), 0o600))

	got, err := LoadConfig(path)
	require.NoError(t, err)
	assert.Equal(t, "mv_secret", got.APIKey)
}

func TestLoadConfig_MalformedJSONNamesTheFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.json")
	require.NoError(t, os.WriteFile(path, []byte("not json"), 0o600))

	_, err := LoadConfig(path)
	require.Error(t, err)
	assert.Contains(t, err.Error(), path)
}

// TestSaveConfig_LeavesNoPartialFileBehind checks the visible residue of a
// successful save: the new contents are there and the temp file is gone. It
// does NOT prove atomicity — nothing here interrupts a write, and this test
// passes equally against a naive os.WriteFile. The test below is the one that
// discriminates.
func TestSaveConfig_LeavesNoPartialFileBehind(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.json")
	require.NoError(t, SaveConfig(path, Config{APIKey: "first"}))
	require.NoError(t, SaveConfig(path, Config{APIKey: "second"}))

	got, err := LoadConfig(path)
	require.NoError(t, err)
	assert.Equal(t, "second", got.APIKey)

	entries, err := os.ReadDir(dir)
	require.NoError(t, err)
	require.Len(t, entries, 1, "the temp file must be renamed away, not left beside the config")
	assert.Equal(t, "config.json", entries[0].Name())
}

// TestSaveConfig_FailedWriteLeavesThePreviousKeyIntact is the real atomicity
// test: it makes the save fail and asserts the credential already on disk
// survived. The failure is injected without a seam in the production code, by
// making the directory unwritable — the atomic path must create a temp file
// there and cannot, so it fails before touching the target. A naive
// truncate-and-write would instead succeed, because writing an existing file
// needs permission on the file, not on its directory; that is exactly the
// difference this test detects.
func TestSaveConfig_FailedWriteLeavesThePreviousKeyIntact(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("unix directory permissions do not carry this meaning on windows")
	}
	if os.Geteuid() == 0 {
		t.Skip("root bypasses directory permission checks")
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "config.json")
	require.NoError(t, SaveConfig(path, Config{APIURL: "https://example.com", APIKey: "first"}))

	// r-x: entries can be read and the existing file opened, but nothing new
	// can be created — so CreateTemp fails and the save aborts.
	//nolint:gosec // G302: intentionally restricting directory for test
	require.NoError(t, os.Chmod(dir, 0o500))
	//nolint:gosec // G302: test cleanup
	t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })

	require.Error(t, SaveConfig(path, Config{APIURL: "https://example.com", APIKey: "second"}),
		"a save that cannot create its temp file must fail rather than write in place")

	got, err := LoadConfig(path)
	require.NoError(t, err)
	assert.Equal(t, "first", got.APIKey,
		"a failed save must leave the previous credential intact")
}

func TestSaveConfig_OverwritesWithoutWideningPermissions(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("unix permission bits do not carry this meaning on windows")
	}
	path := filepath.Join(t.TempDir(), "config.json")
	require.NoError(t, SaveConfig(path, Config{APIKey: "first"}))
	require.NoError(t, SaveConfig(path, Config{APIKey: "second"}))

	fi, err := os.Stat(path)
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o600), fi.Mode().Perm())
}
