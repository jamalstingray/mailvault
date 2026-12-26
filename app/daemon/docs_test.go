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
		for _, m := range mdLink.FindAllStringSubmatch(fencedBlock.ReplaceAllString(docs[f], ""), -1) {
			url := m[1]
			if strings.HasPrefix(url, "http://") || strings.HasPrefix(url, "https://") || strings.HasPrefix(url, "mailto:") {
				continue
			}
			checked++
			path, fragment, _ := strings.Cut(url, "#")
			target := f
			if path != "" {
				target = filepath.ToSlash(filepath.Join(filepath.Dir(f), path))
			}
			if _, err := os.Stat(root + target); err != nil {
				assert.Fail(t, "a link to a file that is not there", "%s links to %s", f, url)
				continue
			}
			if fragment == "" || !strings.HasSuffix(target, ".md") {
				continue
			}
			assert.True(t, headingAnchors(docs[target])[fragment], "%s links to %s: %s has no such heading", f, url, target)
		}
	}
	assert.Greater(t, checked, 40, "the links are being found at all")
}
