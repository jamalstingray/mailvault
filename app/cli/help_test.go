package cli

import (
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

var updateGolden = flag.Bool("update", false, "rewrite the golden files under testdata from what the code does now")

// commandPaths lists every command in the tree, as the words that reach it.
func commandPaths(cmd *cobra.Command, prefix []string) [][]string {
	paths := [][]string{prefix}
	for _, sub := range cmd.Commands() {
		if sub.Name() == "help" || sub.Name() == "completion" {
			continue
		}
		paths = append(paths, commandPaths(sub, append(append([]string{}, prefix...), sub.Name()))...)
	}
	return paths
}

// describeFlags is what help does not show about a command's own flags: the
// default a string flag starts at, and which flags must be given.
func describeFlags(cmd *cobra.Command) string {
	var lines []string
	cmd.LocalNonPersistentFlags().VisitAll(func(f *pflag.Flag) {
		required := ""
		if _, ok := f.Annotations[cobra.BashCompOneRequiredFlag]; ok {
			required = " required"
		}
		lines = append(lines, fmt.Sprintf("  --%s %s default=%q%s", f.Name, f.Value.Type(), f.DefValue, required))
	})
	sort.Strings(lines)
	return strings.Join(lines, "\n")
}

// The help of every command, its aliases and its flags are what people and
// scripts already rely on. They are pinned as a whole, so that moving a
// command's code around cannot change a word of them unnoticed.
//
// After a change that is meant to show: go test ./app/cli -run TestHelp -update
func TestHelp_EveryCommandReadsAsRecorded(t *testing.T) {
	root := newRootCmd(&globals{})
	paths := commandPaths(root, nil)
	require.Greater(t, len(paths), 30, "the tree was walked")

	var got strings.Builder
	for _, path := range paths {
		cmd, _, err := root.Find(path)
		require.NoError(t, err)

		code, stdout, stderr := run(t, append(append([]string{}, path...), "--help")...)
		require.Equal(t, exitOK, code, "%v --help", path)
		require.Empty(t, stderr, "%v --help", path)

		fmt.Fprintf(&got, "==== mailvault %s\n", strings.Join(path, " "))
		fmt.Fprintf(&got, "aliases: %s\n", strings.Join(cmd.Aliases, ", "))
		fmt.Fprintf(&got, "flags:\n%s\n", describeFlags(cmd))
		fmt.Fprintf(&got, "help:\n%s\n", stdout)
	}

	golden := filepath.Join("testdata", "help.golden")
	if *updateGolden {
		require.NoError(t, os.MkdirAll("testdata", 0o750))
		require.NoError(t, os.WriteFile(golden, []byte(got.String()), 0o600))
	}
	want, err := os.ReadFile(golden) //nolint:gosec // G304: a fixed path under testdata
	require.NoError(t, err)
	assert.Equal(t, string(want), got.String())
}
