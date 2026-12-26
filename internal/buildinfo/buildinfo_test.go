package buildinfo

import (
	"runtime/debug"
	"testing"

	"github.com/stretchr/testify/assert"
)

func embedded(moduleVersion, revision, vcsTime string) *debug.BuildInfo {
	bi := &debug.BuildInfo{Main: debug.Module{Version: moduleVersion}}
	if revision != "" {
		bi.Settings = append(bi.Settings, debug.BuildSetting{Key: "vcs.revision", Value: revision})
	}
	if vcsTime != "" {
		bi.Settings = append(bi.Settings, debug.BuildSetting{Key: "vcs.time", Value: vcsTime})
	}
	return bi
}

func TestFill(t *testing.T) {
	const day = "2026-12-25T10:00:00Z"

	tests := []struct {
		name    string
		stamped Info
		bi      *debug.BuildInfo
		want    Info
	}{
		{
			name:    "a release stamps all three, and they win over what the toolchain embedded",
			stamped: Info{Version: "v1.2.3", Commit: "abc1234", Date: day},
			bi:      embedded("v9.9.9", "ffffff", "2020-01-01T00:00:00Z"),
			want:    Info{Version: "v1.2.3", Commit: "abc1234", Date: day},
		},
		{
			name:    "go install of a tagged version: the module version is the version",
			stamped: Info{Version: Dev},
			bi:      embedded("v1.2.3", "", ""),
			want:    Info{Version: "v1.2.3"},
		},
		{
			name:    "a build in a checkout: the commit and its time come from version control",
			stamped: Info{Version: Dev},
			bi:      embedded("(devel)", "abc1234", day),
			want:    Info{Version: Dev, Commit: "abc1234", Date: day},
		},
		{
			name:    "the daemon's and the image's placeholders count as not stamped",
			stamped: Info{Version: "", Commit: "undefined", Date: "undefined"},
			bi:      embedded("", "abc1234", day),
			want:    Info{Version: Dev, Commit: "abc1234", Date: day},
		},
		{
			name:    "the image's default build argument is a placeholder too",
			stamped: Info{Version: Dev, Commit: "unknown", Date: "undefined"},
			bi:      embedded("", "", ""),
			want:    Info{Version: Dev},
		},
		{
			name:    "a stamped commit is kept when only the version is missing",
			stamped: Info{Version: Dev, Commit: "abc1234", Date: day},
			bi:      embedded("v1.2.3", "ffffff", "2020-01-01T00:00:00Z"),
			want:    Info{Version: "v1.2.3", Commit: "abc1234", Date: day},
		},
		{
			name:    "no embedded information at all",
			stamped: Info{Version: Dev},
			bi:      nil,
			want:    Info{Version: Dev},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, fill(tt.stamped, tt.bi))
		})
	}
}

func TestInfo_String(t *testing.T) {
	assert.Equal(t, "v1.2.3 (commit abc1234, built 2026-12-25T10:00:00Z)",
		Info{Version: "v1.2.3", Commit: "abc1234", Date: "2026-12-25T10:00:00Z"}.String())
	assert.Equal(t, "dev (commit -, built -)", Info{Version: Dev}.String(),
		"what is not known is shown as not known, never as a made-up value")
}
