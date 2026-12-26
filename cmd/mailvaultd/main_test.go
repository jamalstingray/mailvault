package main

import (
	"os"
	"os/exec"
	"path/filepath"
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

// buildDaemon builds the daemon the way a release does, with whatever linker
// flags the test gives it, and returns the binary.
func buildDaemon(t *testing.T, ldflags string) string {
	t.Helper()
	bin := filepath.Join(t.TempDir(), "mailvaultd")
	args := []string{"build", "-o", bin}
	if ldflags != "" {
		args = append(args, "-ldflags", ldflags)
	}
	//nolint:gosec // G204: the arguments are this test's own
	out, err := exec.Command("go", append(args, ".")...).CombinedOutput()
	require.NoError(t, err, "%s", out)
	return bin
}

// --version says which build this is and exits 0, without needing a valid
// configuration: it is what an operator runs to check what was installed.
func TestVersionPrintsTheStampedBuildAndExitsCleanly(t *testing.T) {
	bin := buildDaemon(t, "-X main.BuildVersion=v1.2.3 -X main.BuildCommit=abc1234 -X main.BuildTime=2026-12-25T10:00:00Z")

	for _, flag := range []string{"--version", "-v"} {
		cmd := exec.Command(bin, flag) //nolint:gosec // G204: the binary this test just built
		// A configuration that could not start a daemon: --version must not care.
		cmd.Env = append(os.Environ(), "ENVIRONMENT=production", "ROLE=nonsense")
		var stderr strings.Builder
		cmd.Stderr = &stderr
		out, err := cmd.Output()

		require.NoError(t, err, "%s must exit 0, stderr:\n%s", flag, stderr.String())
		assert.Equal(t, "mailvaultd v1.2.3 (commit abc1234, built 2026-12-25T10:00:00Z)\n", string(out), flag)
		assert.Empty(t, stderr.String(), flag)
	}
}

// A build nobody stamped still answers, with what the toolchain recorded and
// never with a placeholder.
func TestVersionOfAnUnstampedBuildHasNoPlaceholder(t *testing.T) {
	bin := buildDaemon(t, "")

	out, err := exec.Command(bin, "--version").Output() //nolint:gosec // G204: the binary this test just built

	require.NoError(t, err)
	assert.True(t, strings.HasPrefix(string(out), "mailvaultd "), "%s", out)
	assert.NotContains(t, string(out), "undefined")
	assert.NotContains(t, string(out), "unknown")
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

// nowhereEnv is a configuration that loads but can reach nothing: no
// database behind the URL and no fixed port. A run that wrongly went on to
// serve fails at once on the database instead of touching one.
func nowhereEnv() []string {
	return append(os.Environ(),
		"ENVIRONMENT=development",
		"ROLE=all",
		"DATABASE_URL=postgres://nobody@127.0.0.1:1/none?sslmode=disable&connect_timeout=2",
		"HTTP_ADDRESS=127.0.0.1:0",
		"SMTP_ADDRESS=127.0.0.1:0",
	)
}

// With no argument mailvaultd serves, so a mistyped command must not be read
// as none: an operator who meant to issue a key would have started a second
// server instead.
func TestAnUnknownCommandIsRefusedInsteadOfServing(t *testing.T) {
	bin := buildDaemon(t, "")

	cmd := exec.Command(bin, "isue-key", "owner@example.com") //nolint:gosec // G204: the binary this test just built
	cmd.Env = nowhereEnv()
	out, err := cmd.CombinedOutput()

	var exit *exec.ExitError
	require.ErrorAs(t, err, &exit, "%s", out)
	assert.Equal(t, 2, exit.ExitCode(), "%s", out)
	assert.Contains(t, string(out), `unknown command "isue-key"`)
	assert.NotContains(t, string(out), "database", "nothing was started")
}

// issue-key is dispatched to, and its refusals come back as the command's
// own, with nothing on stdout where the key would have been.
func TestIssueKeyWithoutAnEmailPrintsItsUsage(t *testing.T) {
	bin := buildDaemon(t, "")

	cmd := exec.Command(bin, "issue-key") //nolint:gosec // G204: the binary this test just built
	cmd.Env = nowhereEnv()
	var stderr strings.Builder
	cmd.Stderr = &stderr
	out, err := cmd.Output()

	var exit *exec.ExitError
	require.ErrorAs(t, err, &exit, "%s", stderr.String())
	assert.Equal(t, 1, exit.ExitCode())
	assert.Contains(t, stderr.String(), "usage: mailvaultd issue-key <email> [key-name]")
	assert.Empty(t, string(out))
}
