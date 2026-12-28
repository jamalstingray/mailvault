package daemon

import (
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"
)

var (
	fencedBlock = regexp.MustCompile("(?s)```.*?```")
	mdHeading   = regexp.MustCompile(`(?m)^#{1,6}\s+(.*?)\s*$`)
	mdLink      = regexp.MustCompile(`\[[^\]]*\]\(([^)\s]+)\)`)
	notInAnchor = regexp.MustCompile(`[^\p{L}\p{N}_\- ]`)
)

// markdownFiles returns every tracked-looking .md file of the repository,
// by path from its root.
func markdownFiles(t *testing.T) []string {
	t.Helper()
	const root = "../.."
	var files []string
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			switch d.Name() {
			case ".git", "build", "dist", "node_modules":
				return filepath.SkipDir
			}
			return nil
		}
		if strings.HasSuffix(path, ".md") {
			rel, err := filepath.Rel(root, path)
			if err != nil {
				return err
			}
			files = append(files, filepath.ToSlash(rel))
		}
		return nil
	})
	require.NoError(t, err)
	require.Contains(t, files, "README.md")
	return files
}

// headingAnchors returns the anchors GitHub gives a document's headings:
// lower case, punctuation dropped, spaces as hyphens, and a number appended
// to a heading that repeats an earlier one.
func headingAnchors(doc string) map[string]bool {
	anchors := map[string]bool{}
	seen := map[string]int{}
	for _, m := range mdHeading.FindAllStringSubmatch(fencedBlock.ReplaceAllString(doc, ""), -1) {
		a := strings.ToLower(strings.TrimSpace(m[1]))
		a = strings.ReplaceAll(notInAnchor.ReplaceAllString(a, ""), " ", "-")
		if n := seen[a]; n > 0 {
			anchors[a+"-"+strconv.Itoa(n)] = true
		} else {
			anchors[a] = true
		}
		seen[a]++
	}
	return anchors
}

// relativeLink is a link from one document to a file beside it.
type relativeLink struct {
	url      string // as written
	target   string // the file it leads to, by path from the repository root
	fragment string // the heading in it, or ""
}

// relativeLinks returns the links in the document at path f that lead to
// files and not to the web. Links inside code blocks are examples, and are
// left out.
func relativeLinks(f, doc string) []relativeLink {
	var links []relativeLink
	for _, m := range mdLink.FindAllStringSubmatch(fencedBlock.ReplaceAllString(doc, ""), -1) {
		url := m[1]
		if strings.HasPrefix(url, "http://") || strings.HasPrefix(url, "https://") || strings.HasPrefix(url, "mailto:") {
			continue
		}
		path, fragment, _ := strings.Cut(url, "#")
		target := f
		if path != "" {
			target = filepath.ToSlash(filepath.Join(filepath.Dir(f), path))
		}
		links = append(links, relativeLink{url: url, target: target, fragment: fragment})
	}
	return links
}

// The guides point at one another, by file and by heading, and a heading is
// renamed or a section moved far more often than the links to it are
// remembered. A link that leads nowhere is the first thing a reader meets.
func TestDocs_EveryRelativeLinkLeadsSomewhere(t *testing.T) {
	const root = "../../"
	files := markdownFiles(t)
	docs := map[string]string{}
	for _, f := range files {
		b, err := os.ReadFile(root + f) //nolint:gosec // paths found by walking the repository
		require.NoError(t, err)
		docs[f] = string(b)
	}

	checked := 0
	for _, f := range files {
		for _, l := range relativeLinks(f, docs[f]) {
			checked++
			if _, err := os.Stat(root + l.target); err != nil {
				assert.Fail(t, "a link to a file that is not there", "%s links to %s", f, l.url)
				continue
			}
			if l.fragment == "" || !strings.HasSuffix(l.target, ".md") {
				continue
			}
			assert.True(t, headingAnchors(docs[l.target])[l.fragment], "%s links to %s: %s has no such heading", f, l.url, l.target)
		}
	}
	assert.Greater(t, checked, 40, "the links are being found at all")
}

// archiveFiles returns, for each archive .goreleaser.yaml describes, the
// files of the repository its `files` list puts in it, by path from the
// root. The executable is not among them: nothing links to it.
func archiveFiles(t *testing.T) map[string][]string {
	t.Helper()
	const root = "../../"
	b, err := os.ReadFile(root + ".goreleaser.yaml")
	require.NoError(t, err)
	var cfg struct {
		Archives []struct {
			ID    string   `yaml:"id"`
			Files []string `yaml:"files"`
		} `yaml:"archives"`
	}
	require.NoError(t, yaml.Unmarshal(b, &cfg))
	require.NotEmpty(t, cfg.Archives)

	var tree []string
	require.NoError(t, filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			switch d.Name() {
			case ".git", "build", "dist", "node_modules":
				return filepath.SkipDir
			}
			return nil
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		tree = append(tree, filepath.ToSlash(rel))
		return nil
	}))

	out := map[string][]string{}
	for _, a := range cfg.Archives {
		require.NotEmpty(t, a.Files, "archive %s lists no files", a.ID)
		for _, pattern := range a.Files {
			match := archiveGlob(t, pattern)
			found := 0
			for _, f := range tree {
				if match.MatchString(f) {
					out[a.ID] = append(out[a.ID], f)
					found++
				}
			}
			require.NotZero(t, found, "archive %s: %q matches no file", a.ID, pattern)
		}
	}
	return out
}

// archiveGlob compiles one entry of an archive's `files` list, in the part
// of goreleaser's glob syntax this repository uses: a literal path, and `*`
// for any run of characters within one path element. `**` is refused, not
// guessed at: goreleaser's reading of it is not the obvious one
// (`dir/**/*` leaves out the files directly in dir), and a test that read
// it otherwise would pass on an archive that is missing files.
func archiveGlob(t *testing.T, pattern string) *regexp.Regexp {
	t.Helper()
	require.NotContains(t, pattern, "**", "list each directory with a single *: %q", pattern)
	re := strings.ReplaceAll(regexp.QuoteMeta(pattern), `\*`, `[^/]*`)
	return regexp.MustCompile("^" + re + "$")
}

// A release archive is read without the repository around it. Every link
// from a document in it has to lead to a file that is in it too: in a
// checkout a link to CONTRIBUTING.md or to a source file leads somewhere,
// and in an archive that leaves them out it is the first thing that fails
// for someone who has just downloaded a release.
func TestDocs_EveryLinkInAReleaseArchiveLeadsToAFileInIt(t *testing.T) {
	const root = "../../"
	archives := archiveFiles(t)
	require.Len(t, archives, 2, "the server's archive and the CLI's")

	for id, files := range archives {
		t.Run(id, func(t *testing.T) {
			inArchive := map[string]bool{}
			for _, f := range files {
				inArchive[f] = true
			}
			require.True(t, inArchive["README.md"], "the front page is in every archive")
			require.True(t, inArchive["LICENSE"])

			checked := 0
			for _, f := range files {
				if !strings.HasSuffix(f, ".md") {
					continue
				}
				b, err := os.ReadFile(root + f) //nolint:gosec // paths found by walking the repository
				require.NoError(t, err)
				for _, l := range relativeLinks(f, string(b)) {
					checked++
					assert.True(t, inArchive[l.target],
						"%s links to %s, and %s is not in the %s archive: add it to .goreleaser.yaml or link to something that is", f, l.url, l.target, id)
				}
			}
			assert.Greater(t, checked, 40, "the links are being found at all")
		})
	}
}

// releaseArchivesEnv names the directory scripts/release-verify.sh unpacks
// a build's archives into, one directory for each archive, named as the
// archive is without its extension.
const releaseArchivesEnv = "MAILVAULT_RELEASE_ARCHIVES"

// The tests above read .goreleaser.yaml the way this file understands it.
// This one reads what goreleaser made of it: the unpacked archives of a
// real build. Each has to hold its executable and the documents the
// configuration lists, no more and no fewer, and every link between those
// documents has to lead to a file that came out of the same archive.
//
// It runs only where a build was unpacked for it, which is `make
// release-verify`: on a snapshot before a tag, and in the release workflow
// on the files that are then uploaded.
func TestRelease_EveryArchiveHoldsWhatItsDocumentsLinkTo(t *testing.T) {
	dir := os.Getenv(releaseArchivesEnv)
	if dir == "" {
		t.Skipf("%s is not set: make release-verify runs this on a build's archives", releaseArchivesEnv)
	}
	listed := archiveFiles(t)
	entries, err := os.ReadDir(dir)
	require.NoError(t, err)

	perBinary := map[string]int{}
	for _, e := range entries {
		require.True(t, e.IsDir(), "%s: expected one directory for each archive", e.Name())
		binary, _, ok := strings.Cut(e.Name(), "_")
		require.True(t, ok, "%s is not named like an archive", e.Name())
		want, ok := listed[binary]
		require.True(t, ok, "%s: .goreleaser.yaml has no archive %q", e.Name(), binary)
		perBinary[binary]++

		t.Run(e.Name(), func(t *testing.T) {
			// An os.Root, so that a link out of the archive ("../x") is a
			// link that leads nowhere and not a file found beside it.
			root, err := os.OpenRoot(filepath.Join(dir, e.Name()))
			require.NoError(t, err)
			defer func() { require.NoError(t, root.Close()) }()

			var got []string
			require.NoError(t, fs.WalkDir(root.FS(), ".", func(path string, d fs.DirEntry, err error) error {
				if err != nil || d.IsDir() {
					return err
				}
				got = append(got, path)
				return nil
			}))
			assert.ElementsMatch(t, append([]string{binary}, want...), got,
				"the archive holds its executable and the files .goreleaser.yaml lists, as this test reads that list")

			info, err := root.Stat(binary)
			require.NoError(t, err)
			assert.NotZero(t, info.Mode()&0o111, "%s is not executable", binary)

			docs := map[string]string{}
			for _, f := range got {
				if strings.HasSuffix(f, ".md") {
					b, err := root.ReadFile(f)
					require.NoError(t, err)
					docs[f] = string(b)
				}
			}
			checked := 0
			for f, doc := range docs {
				for _, l := range relativeLinks(f, doc) {
					checked++
					if _, err := root.Stat(l.target); err != nil {
						assert.Fail(t, "a link to a file the archive does not hold", "%s links to %s", f, l.url)
						continue
					}
					if l.fragment != "" && strings.HasSuffix(l.target, ".md") {
						assert.True(t, headingAnchors(docs[l.target])[l.fragment], "%s links to %s: %s has no such heading", f, l.url, l.target)
					}
				}
			}
			assert.Greater(t, checked, 40, "the links are being found at all")
		})
	}
	for binary := range listed {
		assert.Equal(t, 4, perBinary[binary], "archives of %s: one for each of linux and darwin on amd64 and arm64", binary)
	}
}
