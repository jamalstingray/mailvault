package main

import (
	"os/exec"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestHelpExitsCleanly guards against a regression to panic(...) on
// conf.ErrHelpWanted: --help must print usage and exit 0, not dump a Go
// stack trace with a non-zero status.
func TestHelpExitsCleanly(t *testing.T) {
	cmd := exec.Command("go", "run", ".", "--help")
	out, err := cmd.CombinedOutput()
	require.NoError(t, err, "mailvaultd --help must exit 0, got output:\n%s", out)

	assert.NotContains(t, string(out), "panic:",
		"mailvaultd --help must not panic")
	assert.Contains(t, string(out), "OPTIONS", "expected conf-generated usage text")
}

// TestInvalidConfigExitsNonZero confirms an actual config error (as opposed
// to --help) still fails loudly with a non-zero exit status.
func TestInvalidConfigExitsNonZero(t *testing.T) {
	cmd := exec.Command("go", "run", ".", "--shutdown-timeout=not-a-duration")
	out, err := cmd.CombinedOutput()
	require.Error(t, err, "an invalid config value must not exit 0")

	var exitErr *exec.ExitError
	require.ErrorAs(t, err, &exitErr)
	assert.NotEqual(t, 0, exitErr.ExitCode())
	assert.False(t, strings.Contains(string(out), "panic:"),
		"config errors must print a clear message, not a stack trace")
}

// TestDaemonDoesNotLinkTheDecryptionPackage keeps "the server never decrypts"
// a property of the binary: inbox mail is opened by clients only.
func TestDaemonDoesNotLinkTheDecryptionPackage(t *testing.T) {
	out, err := exec.Command("go", "list", "-deps", ".").Output()
	require.NoError(t, err)

	for _, dep := range strings.Fields(string(out)) {
		assert.False(t, strings.HasSuffix(dep, "pkg/mailvault/inboxcrypt"), "mailvaultd links %s", dep)
	}
}
