#!/bin/sh
# Downloads the right ngmym binary for this machine from GitHub and checks
# its checksum. It installs nothing and needs no root: it leaves a file named
# "ngmym" in the current directory, and you then run "sudo ./ngmym install".
#
#   curl -fsSL https://raw.githubusercontent.com/mycollablab/ngmym/main/get.sh | sh
#
# Environment:
#   NGMYM_VERSION   a release such as v0.1.0, or "edge" for the newest build
#                   of main (default: the latest release)
#   NGMYM_BUILD     "full" or "lite" (default: full where the CPU can run it)
set -eu

repo="mycollablab/ngmym"
version="${NGMYM_VERSION:-latest}"

fail() { echo "get.sh: $*" >&2; exit 1; }
need() { command -v "$1" >/dev/null 2>&1 || fail "this script needs \"$1\""; }
need curl
need sha256sum
[ "$(uname -s)" = Linux ] || fail "ngmym runs on Linux; this is $(uname -s)"

case "$(uname -m)" in
  x86_64 | amd64) arch=amd64 ;;
  aarch64 | arm64) arch=arm64 ;;
  *) fail "no build for this processor type: $(uname -m)" ;;
esac

# The full build includes the analytics database, which on x86-64 needs a
# CPU with AVX and cannot even start without it. It also needs glibc.
build="${NGMYM_BUILD:-}"
if [ -z "$build" ]; then
  build=full
  if [ "$arch" = amd64 ] && ! grep -qw avx /proc/cpuinfo 2>/dev/null; then
    build=lite
    echo "This CPU has no AVX: taking ngmym-lite, the build without traffic analytics."
  elif ! (ldd --version 2>&1 | grep -qi -e glibc -e "gnu libc"); then
    build=lite
    echo "This system does not use glibc: taking ngmym-lite, the build without traffic analytics."
  fi
fi
case "$build" in
  full) asset="ngmym-linux-$arch" ;;
  lite) asset="ngmym-lite-linux-$arch" ;;
  *) fail "NGMYM_BUILD must be full or lite" ;;
esac

if [ "$version" = latest ]; then
  base="https://github.com/$repo/releases/latest/download"
else
  base="https://github.com/$repo/releases/download/$version"
fi

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
echo "Downloading $asset ($version) ..."
curl -fsSL -o "$tmp/$asset" "$base/$asset" || fail "could not download $base/$asset"
curl -fsSL -o "$tmp/SHA256SUMS" "$base/SHA256SUMS" || fail "could not download the checksums"
(cd "$tmp" && grep " $asset\$" SHA256SUMS | sha256sum -c - >/dev/null) || fail "the checksum of $asset does not match: not keeping it"

chmod +x "$tmp/$asset"
mv "$tmp/$asset" ./ngmym
echo "Saved ./ngmym: $(./ngmym version 2>/dev/null || echo "(could not run it here)")"
echo
echo "Next:  sudo ./ngmym install"
