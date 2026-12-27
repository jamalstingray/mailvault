#!/bin/sh
# Checks the files a release is made of: the archives and the checksum file
# goreleaser left in a directory, which are the files that get uploaded. It
# builds nothing. What it reads is what ships, so a check that passes here
# was not passed by some other build of the same commit.
#
#   scripts/release-verify.sh <dist> <govulncheck>
#
# It checks that:
#   - there are eight archives, the server and the CLI for linux and darwin
#     on amd64 and arm64, named for the version, and nothing else to upload;
#   - checksums.txt names those eight and no other file, and every sum holds;
#   - every archive holds its executable, the documents .goreleaser.yaml
#     lists and nothing more, and no document in it links to a file that is
#     not in it (app/daemon/docs_test.go, on the unpacked archives);
#   - every executable was built for the system its archive is named for,
#     without cgo, by the Go release this repository asks for;
#   - the executables for this machine run and say the version;
#   - govulncheck finds no known vulnerability in any of the eight.
set -eu

dist="${1:?usage: release-verify.sh <dist> <govulncheck>}"
govulncheck="${2:?usage: release-verify.sh <dist> <govulncheck>}"
root="$(cd "$(dirname "$0")/.." && pwd)"
dist="$(cd "$dist" && pwd)"

fail() { echo "release-verify: $*" >&2; exit 1; }

version="$(sed -n 's/.*"version":"\([^"]*\)".*/\1/p' "$dist/metadata.json")"
[ -n "$version" ] || fail "no version in $dist/metadata.json"
echo "== verifying the release files of $version in $dist"

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT INT TERM

expected="$work/expected"
for binary in mailvault mailvaultd; do
	for os in darwin linux; do
		for arch in amd64 arm64; do
			echo "${binary}_${version}_${os}_${arch}.tar.gz"
		done
	done
done | sort > "$expected"

(cd "$dist" && ls | grep '\.tar\.gz$' | sort) > "$work/found"
diff "$expected" "$work/found" >&2 || fail "the archives in $dist are not the eight a release has (expected on the left)"

[ -f "$dist/checksums.txt" ] || fail "no checksums.txt"
awk '{print $2}' "$dist/checksums.txt" | sort > "$work/summed"
diff "$expected" "$work/summed" >&2 || fail "checksums.txt does not name exactly the eight archives (expected on the left)"
(cd "$dist" && sha256sum --check --strict checksums.txt) || fail "a checksum does not hold"

goversion="$(cd "$root" && go env GOVERSION)"
hostos="$(go env GOOS)"
hostarch="$(go env GOARCH)"
mkdir "$work/archives"
while read -r archive; do
	name="${archive%.tar.gz}"
	binary="${name%%_*}"
	rest="${name#"${binary}_${version}_"}"
	os="${rest%_*}"
	arch="${rest#*_}"
	mkdir "$work/archives/$name"
	tar -xzf "$dist/$archive" -C "$work/archives/$name"
	exe="$work/archives/$name/$binary"
	[ -f "$exe" ] || fail "$archive holds no $binary"

	info="$(go version -m "$exe")" || fail "$archive: $binary is not a Go executable"
	echo "$info" | head -n 1 | grep -q " $goversion\$" || fail "$archive: built by $(echo "$info" | head -n 1 | awk '{print $NF}'), not $goversion"
	for setting in "GOOS=$os" "GOARCH=$arch" "CGO_ENABLED=0" "-trimpath=true"; do
		echo "$info" | grep -q "build[[:space:]]*$setting\$" || fail "$archive: $binary was not built with $setting"
	done

	if [ "$os" = "$hostos" ] && [ "$arch" = "$hostarch" ]; then
		case "$binary" in
			mailvault) said="$("$exe" version)" ;;
			*) said="$("$exe" --version)" ;;
		esac
		echo "$said" | grep -q "v$version" || fail "$archive: $binary runs and does not say v$version: $said"
		echo "-- $archive runs: $(echo "$said" | head -n 1)"
	fi
done < "$expected"

echo "== archive contents and the links between their documents"
(cd "$root" && MAILVAULT_RELEASE_ARCHIVES="$work/archives" go test ./app/daemon -run '^TestRelease_' -count=1) ||
	fail "an archive does not hold what it should"

echo "== known vulnerabilities in the eight executables"
while read -r archive; do
	name="${archive%.tar.gz}"
	echo "-- govulncheck $archive"
	"$govulncheck" -mode=binary "$work/archives/$name/${name%%_*}" || fail "$archive: govulncheck"
done < "$expected"

echo "== ok: these are the files of $version"
cat "$dist/checksums.txt"
