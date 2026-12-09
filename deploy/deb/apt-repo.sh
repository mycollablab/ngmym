#!/bin/sh
# Builds a signed apt repository from a directory of ngmym .deb files.
#
#   deploy/deb/apt-repo.sh DEBDIR OUTDIR KEYID
#
# OUTDIR gets the usual layout (pool/ and dists/stable/main/binary-*/),
# signed with KEYID from the current GnuPG keyring. GitHub Pages serves it;
# see .github/workflows/pages.yml. Needs apt-ftparchive (apt-utils) and gpg.
set -eu

[ $# -eq 3 ] || { sed -n 2,8p "$0" >&2; exit 2; }
debdir="$1" out="$2" key="$3"
suite=stable

mkdir -p "$out/pool/main"
cp "$debdir"/*.deb "$out/pool/main/"
cd "$out"
for arch in amd64 arm64; do
  d="dists/$suite/main/binary-$arch"
  mkdir -p "$d"
  apt-ftparchive --arch "$arch" packages pool > "$d/Packages"
  gzip -9nkf "$d/Packages"
done
apt-ftparchive \
  -o "APT::FTPArchive::Release::Origin=ngmym" \
  -o "APT::FTPArchive::Release::Label=ngmym" \
  -o "APT::FTPArchive::Release::Suite=$suite" \
  -o "APT::FTPArchive::Release::Codename=$suite" \
  -o "APT::FTPArchive::Release::Architectures=amd64 arm64" \
  -o "APT::FTPArchive::Release::Components=main" \
  -o "APT::FTPArchive::Release::Description=ngmym packages from GitHub releases" \
  release "dists/$suite" > Release.tmp
mv Release.tmp "dists/$suite/Release"
gpg --batch --yes --local-user "$key" --clearsign -o "dists/$suite/InRelease" "dists/$suite/Release"
gpg --batch --yes --local-user "$key" --armor --detach-sign -o "dists/$suite/Release.gpg" "dists/$suite/Release"
echo "apt repository in $out: $(ls pool/main | wc -l) package(s)"
