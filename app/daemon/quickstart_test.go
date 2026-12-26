package daemon

import (
	"net"
	"os"
	"regexp"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// readRepoFile reads a file from the root of the repository.
func readRepoFile(t *testing.T, name string) string {
	t.Helper()
	b, err := os.ReadFile("../../" + name) //nolint:gosec // a fixed set of names, under the repository
	require.NoError(t, err)
	return string(b)
}

// imageHTTPPorts reads from the Dockerfile the port the image declares and
// the port the daemon inside it listens on.
func imageHTTPPorts(t *testing.T) (exposed, listens string) {
	t.Helper()
	dockerfile := readRepoFile(t, "Dockerfile")

	expose := regexp.MustCompile(`(?m)^EXPOSE[ \t]+(.+)$`).FindAllStringSubmatch(dockerfile, -1)
	require.Len(t, expose, 1, "one EXPOSE line")
	exposed = expose[0][1]
	require.Regexp(t, `^\d+$`, exposed, "only the HTTP port is exposed: see the Dockerfile's own comment")

	env := regexp.MustCompile(`(?m)^ENV[ \t]+HTTP_ADDRESS=(\S+)$`).FindAllStringSubmatch(dockerfile, -1)
	require.Len(t, env, 1, "the image says where its HTTP listener binds; the daemon's own default is not the port it exposes")
	host, port, err := net.SplitHostPort(env[0][1])
	require.NoError(t, err)
	assert.Equal(t, "0.0.0.0", host, "inside a container, loopback is unreachable from outside it")
	return exposed, port
}

// defaultHTTPPort is the port a daemon started with no HTTP_ADDRESS serves.
func defaultHTTPPort(t *testing.T) string {
	t.Helper()
	var cfg Config
	require.NoError(t, cfg.Load("TESTMVQS"))
	_, port, err := net.SplitHostPort(cfg.HTTPAddress)
	require.NoError(t, err)
	return port
}

// The image declared one port and listened on another: EXPOSE said 8888
// while the daemon, given no HTTP_ADDRESS, bound its default. A platform
// that routes to the declared port, or a reader who publishes it, reached
// nothing.
func TestImage_ListensOnThePortItExposes(t *testing.T) {
	exposed, listens := imageHTTPPorts(t)

	assert.Equal(t, exposed, listens)
}

// portsCalled returns the ports a guide has its reader call on this machine.
func portsCalled(doc string) map[string]int {
	used := map[string]int{}
	for _, m := range regexp.MustCompile(`https?://(?:localhost|127\.0\.0\.1):(\d+)`).FindAllStringSubmatch(doc, -1) {
		used[m[1]]++
	}
	return used
}

// The guides are followed by copying them. Every address one has a reader
// call is one a server started the way that guide says is listening on: the
// daemon's default for the binary the README builds, the image's for the
// container docs/running.md starts.
func TestGuides_CallTheServerOnAPortItListensOn(t *testing.T) {
	local := defaultHTTPPort(t)
	_, image := imageHTTPPorts(t)
	require.NotEqual(t, local, image, "the test below tells the two guides apart by port")

	// The README and the API walkthrough run the binary.
	readme := readRepoFile(t, "README.md")
	for _, guide := range []string{"README.md", "docs/api.md"} {
		used := portsCalled(readRepoFile(t, guide))
		assert.NotZero(t, used[local], "%s calls the binary's default port", guide)
		for port := range used {
			assert.Equal(t, local, port, "%s calls a port nothing in it starts", guide)
		}
	}
	// And the README says which port that is, in so many words.
	assert.Regexp(t, "`HTTP_ADDRESS`, default\\s+`0\\.0\\.0\\.0:"+local+"`", readme)

	// The production guide runs the image.
	running := readRepoFile(t, "docs/running.md")
	used := portsCalled(running)
	assert.NotZero(t, used[image], "the container guide calls the image's port")
	for port := range used {
		assert.Equal(t, image, port, "docs/running.md calls a port nothing in it starts")
	}
	assert.Contains(t, running, "HTTP_ADDRESS=0.0.0.0:"+image)
	assert.Contains(t, running, "-p "+image+":"+image, "the container is published on the port it listens on")
}

// Port 25 cannot be bound without privilege, which is the first thing a
// reader following the local guide would otherwise find out. The guide
// starts the daemon on a port anyone can bind, and says why.
func TestReadme_TheLocalGuideDoesNotNeedAPrivilegedPort(t *testing.T) {
	readme := readRepoFile(t, "README.md")

	start := regexp.MustCompile(`(?m)^(\S+=\S+ )*\./build/mailvaultd$`).FindAllString(readme, -1)
	require.NotEmpty(t, start, "the guide starts the daemon it built")
	for _, line := range start {
		assert.Regexp(t, `SMTP_ADDRESS=\S+:(\d{4,5}) `, line, "started as written, by an ordinary user")
	}
}
