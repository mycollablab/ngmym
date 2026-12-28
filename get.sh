#!/bin/sh
# Downloads the right ngmym binary for this machine from GitHub and checks
# its checksum and the signature of the checksums (with the key that signs
# the apt repository, fingerprint 516747D0E83B8E45F2DB8EFC567B906C6442F80D). It installs nothing and needs no root: it leaves a file named
# "ngmym" in the current directory, and you then run "sudo ./ngmym install".
#
#   curl -fsSL https://raw.githubusercontent.com/mycollablab/ngmym/main/get.sh | sh
#
# Environment:
#   NGMYM_VERSION   a release such as v0.1.0, or "edge" for the newest build
#                   of main (default: the latest release)
#   NGMYM_BUILD     "full" or "lite" (default: full where the CPU can run it)
#   NGMYM_SKIP_SIGNATURE=1  only for releases before v0.1.12, which are not
#                   signed (the checksum is still checked)
set -eu

# The release signing key (the apt repository's), in the form gpgv reads.
signing_key="mDMEaxlXAxYJKwYBBAHaRw8BAQdAjo+u7qJouLZDQgebkhp3RuO7CSxoD4Qoj7VT5SHkgHm0RG5nbXltIGFwdCByZXBvc2l0b3J5IDw0MTEyMTc5MitteWNvbGxhYmxhYkB1c2Vycy5ub3JlcGx5LmdpdGh1Yi5jb20+iJMEExYKADsWIQRRZ0fQ6DuORfLbjvxWe5BsZEL4DQUCaxlXAwIbAwULCQgHAgIiAgYVCgkICwIEFgIDAQIeBwIXgAAKCRBWe5BsZEL4DRH5AP9DR7iZgf7arIrkpYHXnt40lQZMyTOZaJsk3LPzS4yrKwEA3vtwVJM/vUWg9/yYqIIiSY9MFAdH53cyrrCF0I1FNQA="

# Everything runs from main, called on the last line: if the download of
# this script is cut short, nothing runs at all.
main() {
repo="mycollablab/ngmym"
version="${NGMYM_VERSION:-latest}"

fail() { echo "get.sh: $*" >&2; exit 1; }
need() { command -v "$1" >/dev/null 2>&1 || fail "this script needs \"$1\""; }
need curl
need sha256sum
need base64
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

if [ "$version" = edge ]; then
  echo "Note: edge is the newest build of main, not a release."
fi

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
get() { curl -fsSL --proto '=https' --proto-redir '=https' -o "$1" "$2"; }
echo "Downloading $asset ($version) ..."
get "$tmp/$asset" "$base/$asset" || fail "could not download $base/$asset"
get "$tmp/SHA256SUMS" "$base/SHA256SUMS" || fail "could not download the checksums"

# The checksums are signed: a checksum file from the same place as the
# binary only shows the download is complete, the signature shows who made it.
if [ "${NGMYM_SKIP_SIGNATURE:-}" = 1 ]; then
  echo "Warning: not checking the signature (NGMYM_SKIP_SIGNATURE=1)." >&2
else
  need gpgv
  get "$tmp/SHA256SUMS.asc" "$base/SHA256SUMS.asc" ||
    fail "could not download the signature of the checksums (releases before v0.1.12 have none: set NGMYM_SKIP_SIGNATURE=1 for those)"
  echo "$signing_key" | base64 -d > "$tmp/ngmym.gpg"
  gpgv --keyring "$tmp/ngmym.gpg" "$tmp/SHA256SUMS.asc" "$tmp/SHA256SUMS" >/dev/null 2>&1 ||
    fail "the signature of the checksums is not valid: not keeping anything"
fi
(cd "$tmp" && grep " $asset\$" SHA256SUMS | sha256sum -c - >/dev/null) || fail "the checksum of $asset does not match: not keeping it"

chmod +x "$tmp/$asset"
mv "$tmp/$asset" ./ngmym
echo "Saved ./ngmym: $(./ngmym version 2>/dev/null || echo "(could not run it here)")"
echo
echo "Next:  sudo ./ngmym install"
}

main "$@"
