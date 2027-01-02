#!/usr/bin/env bash
#
# Is the version in Cargo.toml tagged, but not yet on crates.io?
#
# release-plz works out what is unreleased by comparing the tree with what is
# on crates.io. Between the tag and the end of release.yml's publish, that
# answer is wrong: the changes just released still look unreleased, and it
# opens a PR that would release them a second time under the next number.
# release-plz.yml asks this script first, and holds while the answer is yes.
#
# Prints `true` or `false` on stdout and the reason on stderr. Exits non-zero
# when crates.io gives no clear answer, rather than guessing.
#
# A version with no tag is not in flight: that is a hand bump (`make bump`),
# which release-plz is meant to see.
set -euo pipefail

cd "$(dirname "$0")/.."

version="${1:-$(./scripts/bump_version.py --check)}"

if ! git rev-parse --quiet --verify "refs/tags/v${version}" >/dev/null; then
  echo "v${version} is not tagged: no release in flight" >&2
  echo false
  exit 0
fi

# Both crates, because a publish that stopped between them is not finished.
# crates.io answers 403 to a request without a User-Agent.
for crate in modelpipe modelpipe-cli; do
  url="https://crates.io/api/v1/crates/${crate}/${version}"
  code="$(curl -sS --retry 3 -o /dev/null -w '%{http_code}' \
    -A "modelpipe-release (+https://github.com/mmogr/modelpipe)" "$url")"
  case "$code" in
    200) ;;
    404)
      echo "v${version} is tagged, but ${crate} ${version} is not on crates.io: release in flight" >&2
      echo true
      exit 0
      ;;
    *)
      echo "crates.io answered ${code} for ${url}; refusing to guess" >&2
      exit 1
      ;;
  esac
done

echo "v${version} is tagged and published: no release in flight" >&2
echo false
