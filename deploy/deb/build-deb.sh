#!/bin/sh
# Wraps a built ngmym binary in a Debian package (.deb) for Debian and Ubuntu.
#
#   deploy/deb/build-deb.sh VERSION ARCH BUILD BINARY OUTDIR
#
#   VERSION  the release, such as v0.1.1, or edge-<sha> for a build of main
#   ARCH     amd64 or arm64
#   BUILD    full (package "ngmym") or lite (package "ngmym-lite")
#   BINARY   the binary to package
#   OUTDIR   where the .deb goes
#
# The package only puts the binary in place, as /usr/bin/ngmym. Setting the
# server up stays the job of "sudo ngmym install", which sees that it runs
# from the package and leaves upgrades to apt. Needs dpkg-deb and objdump.
set -eu

[ $# -eq 5 ] || { sed -n 2,15p "$0" >&2; exit 2; }
version="$1" arch="$2" build="$3" binary="$4" outdir="$5"
here="$(cd "$(dirname "$0")" && pwd)"

# dpkg versions must start with a digit. A build of main sorts below every
# release ("~"), so a numbered release always replaces it.
case "$version" in
  v[0-9]*) debver="${version#v}" ;;
  edge-*) debver="0~edge+${version#edge-}" ;;
  *) echo "build-deb.sh: unexpected version $version" >&2; exit 2 ;;
esac
debver="$(printf %s "$debver" | tr -c 'A-Za-z0-9.+~\n' '~')"

case "$build" in
  full) pkg=ngmym other=ngmym-lite
        desc="nginx manager with traffic analytics" ;;
  lite) pkg=ngmym-lite other=ngmym
        desc="nginx manager (build without traffic analytics)" ;;
  *) echo "build-deb.sh: BUILD must be full or lite" >&2; exit 2 ;;
esac

# Both need nginx (1.22 is the oldest the installer accepts). The full
# build also links glibc dynamically: depend on the newest symbol version
# it uses. The lite build is static and needs no library.
depends="nginx (>= 1.22)"
if objdump -p "$binary" | grep -q 'NEEDED.*libc\.so'; then
  glibc="$(objdump -T "$binary" | grep -o 'GLIBC_[0-9.]*' | sed 's/GLIBC_//' | sort -uV | tail -1)"
  depends="libc6 (>= $glibc), $depends"
fi

root="$(mktemp -d)"
trap 'rm -rf "$root"' EXIT
chmod 0755 "$root"
install -d "$root/DEBIAN" "$root/usr/bin" "$root/usr/share/doc/$pkg"
install -m 0755 "$binary" "$root/usr/bin/ngmym"
install -m 0644 "$here/copyright" "$root/usr/share/doc/$pkg/copyright"
for f in postinst prerm postrm; do
  install -m 0755 "$here/$f" "$root/DEBIAN/$f"
done
size="$(du -sk --exclude=DEBIAN "$root" | cut -f1)"

{
  echo "Package: $pkg"
  echo "Version: $debver"
  echo "Architecture: $arch"
  echo "Maintainer: mycollablab <41121792+mycollablab@users.noreply.github.com>"
  echo "Installed-Size: $size"
  echo "Depends: $depends"
  echo "Recommends: sudo"
  echo "Suggests: libnginx-mod-stream"
  echo "Conflicts: $other"
  echo "Replaces: $other"
  echo "Provides: ngmym-server"
  echo "Section: web"
  echo "Priority: optional"
  echo "Homepage: https://github.com/mycollablab/ngmym"
  echo "Description: $desc"
  echo " ngmym manages nginx (proxy hosts, redirects, streams, certificates)"
  echo " from a web interface and records traffic analytics from its access log."
  echo " ."
  echo " After installing the package, run \"sudo ngmym install\" to set up the"
  echo " service. apt upgrades the binary and the package restarts the service."
} > "$root/DEBIAN/control"

mkdir -p "$outdir"
out="$outdir/${pkg}_${debver}_${arch}.deb"
dpkg-deb --root-owner-group -Zxz --build "$root" "$out" >/dev/null
echo "$out"
