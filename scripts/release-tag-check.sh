#!/bin/sh
# Says whether a version tag may be pushed, or was rightly pushed.
#
#   scripts/release-tag-check.sh v0.2.0-rc.1
#
# Pushing a tag is what publishes a Go module version: the first `go get`
# of it anywhere makes proxy.golang.org keep that commit under that version
# for good, whatever happens to the tag or to the draft release afterwards.
# So this runs before the tag is pushed (it then checks HEAD) and again in
# the release workflow (it then checks the tag's commit). It refuses:
#
#   - a tag that is not vX.Y.Z or vX.Y.Z-rc.N;
#   - a commit that is not on origin/main;
#   - a release, other than a candidate, whose commit has no section for it
#     in CHANGELOG.md: the tag fixes what that file says about the version;
#   - a version the proxy already serves from another commit, which is how
#     v0.1.0, the earlier implementation, would be refused. A published
#     version is never used again: the next one is cut instead.
#
# It asks the proxy for its list of versions, and for the record of this one
# only if it is on the list, so that asking does not itself publish it.
set -eu

tag="${1:?usage: release-tag-check.sh <tag>}"
module=github.com/mailvault/mailvault
proxy=https://proxy.golang.org
root="$(cd "$(dirname "$0")/.." && pwd)"

fail() {
	echo "release-tag-check: $*" >&2
	exit 1
}

echo "$tag" | grep -Eq '^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-rc\.[1-9][0-9]*)?$' ||
	fail "$tag is not a version this repository releases: vX.Y.Z or vX.Y.Z-rc.N"

if commit="$(git -C "$root" rev-parse --verify --quiet "refs/tags/$tag^{commit}")"; then
	echo "-- $tag is at $commit"
else
	commit="$(git -C "$root" rev-parse --verify HEAD)"
	echo "-- $tag does not exist yet: checking HEAD, $commit"
fi

git -C "$root" rev-parse --verify --quiet refs/remotes/origin/main >/dev/null ||
	fail "there is no origin/main here to compare with: fetch it"
git -C "$root" merge-base --is-ancestor "$commit" refs/remotes/origin/main ||
	fail "$commit is not on origin/main: a release is cut from main"

case "$tag" in
*-rc.*) ;;
*)
	git -C "$root" show "$commit:CHANGELOG.md" | grep -Eq "^## $(echo "$tag" | sed 's/\./\\./g') - [0-9]{4}-[0-9]{2}-[0-9]{2}\$" ||
		fail "CHANGELOG.md at $commit has no \"## $tag - YYYY-MM-DD\" section: move what is under Unreleased first"
	# The README goes into every archive, so it has to be true of the
	# release it is in.
	if git -C "$root" show "$commit:README.md" | grep -Fq 'Status: pre-release'; then
		fail "README.md at $commit still says \"Status: pre-release\": see \"The first release\" in CONTRIBUTING.md"
	fi
	;;
esac

versions="$(curl -fsS --max-time 30 "$proxy/$module/@v/list")" ||
	fail "could not ask $proxy which versions it serves"
if echo "$versions" | grep -Fxq "$tag"; then
	record="$(curl -fsS --max-time 30 "$proxy/$module/@v/$tag.info")" ||
		fail "could not read the proxy's record of $tag"
	served="$(echo "$record" | sed -n 's/.*"Hash":"\([0-9a-f]*\)".*/\1/p')"
	[ -n "$served" ] || fail "the proxy serves $tag and does not say from which commit: $record"
	[ "$served" = "$commit" ] ||
		fail "the proxy already serves $tag from $served, not $commit. A published version is never used again: cut the next one"
	echo "-- the proxy serves $tag from this commit"
else
	echo "-- the proxy does not serve $tag yet"
fi
echo "== ok: $tag at $commit"
