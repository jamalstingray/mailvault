package cli

import (
	"github.com/mailvault/mailvault/internal/buildinfo"
	"github.com/spf13/cobra"
)

// Build identity. A release sets these with:
//
//	-ldflags "-X github.com/mailvault/mailvault/app/cli.version=v1.2.3 ..."
//
// A plain `go build` leaves them at these defaults and buildInfo fills in
// what the module graph knows.
var (
	version = "dev"
	commit  = ""
	date    = ""
)

// buildInfo returns the version, commit and build date, consulting the
// embedded build info for whatever ldflags did not set.
func buildInfo() (v, c, d string) {
	b := buildinfo.Resolve(buildinfo.Info{Version: version, Commit: commit, Date: date})
	return b.Version, b.Commit, b.Date
}

func newVersionCmd(g *globals) *cobra.Command {
	return &cobra.Command{
		Use:   "version",
		Short: "Print the version of this binary",
		Args:  usageArgs(cobra.NoArgs),
		// version touches no configuration, and it is the one command worth
		// running on an install that is broken. Its own hook overrides the
		// root's - cobra runs only the closest one in the chain - so a config
		// file whose mode has drifted cannot take it down.
		PersistentPreRunE: func(*cobra.Command, []string) error {
			return g.resolve(false)
		},
		RunE: func(*cobra.Command, []string) error {
			v, c, d := buildInfo()
			p := g.printer()
			if p.json {
				return p.JSON(map[string]string{"version": v, "commit": c, "date": d})
			}
			p.Fields("version:", v, "commit:", orDash(c), "built:", orDash(d))
			return nil
		},
	}
}

func orDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}
