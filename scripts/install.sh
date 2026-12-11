#!/bin/sh
# Install the seitan binary from GitHub releases (Linux and macOS).
#
#   curl -fsSL https://github.com/Scronkfinkle/seitan/releases/latest/download/install.sh | sh
#
# Downloads the archive for this OS/arch straight from GitHub (never via the
# relay), checks it against the release's SHA256SUMS, and installs `seitan` to
# $SEITAN_INSTALL_DIR (default ~/.local/bin). Pin a release with
# SEITAN_VERSION=v0.2.0. For stronger checks see "Verifying what you run" in
# the README (gh attestation verify).
set -eu

REPO=Scronkfinkle/seitan
DIR=${SEITAN_INSTALL_DIR:-"$HOME/.local/bin"}

die() { echo "seitan install: $*" >&2; exit 1; }

if command -v curl >/dev/null 2>&1; then
  fetch() { curl -fsSL --proto '=https' --tlsv1.2 -o "$2" "$1"; }
  final_url() { curl -fsSLI --proto '=https' --tlsv1.2 -o /dev/null -w '%{url_effective}' "$1"; }
elif command -v wget >/dev/null 2>&1; then
  fetch() { wget -q --https-only -O "$2" "$1"; }
  final_url() { wget -q --https-only --max-redirect=5 -S --spider "$1" 2>&1 | sed -n 's/^ *[Ll]ocation: *//p' | tail -n 1 | tr -d '\r'; }
else
  die "need curl or wget"
fi

case $(uname -s) in
  Linux) os=linux ;;
  Darwin) os=darwin ;;
  *) die "unsupported OS $(uname -s); on Windows download the zip from https://github.com/$REPO/releases/latest" ;;
esac
case $(uname -m) in
  x86_64 | amd64) arch=amd64 ;;
  aarch64 | arm64) arch=arm64 ;;
  *) die "unsupported architecture $(uname -m)" ;;
esac

version=${SEITAN_VERSION:-}
if [ -z "$version" ]; then
  # /releases/latest redirects to /releases/tag/<version>
  version=$(final_url "https://github.com/$REPO/releases/latest")
  version=${version##*/}
fi
case $version in
  v[0-9]*) ;;
  *) die "couldn't determine the latest release (got '$version'); set SEITAN_VERSION=vX.Y.Z" ;;
esac

name=seitan_${version}_${os}_${arch}
base=https://github.com/$REPO/releases/download/$version

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT INT TERM

echo "downloading seitan $version ($os/$arch)"
fetch "$base/$name.tar.gz" "$tmp/$name.tar.gz" || die "download failed: $base/$name.tar.gz"
fetch "$base/SHA256SUMS" "$tmp/SHA256SUMS" || die "download failed: $base/SHA256SUMS"

want=$(awk -v f="$name.tar.gz" '$2 == f || $2 == "*" f { print $1 }' "$tmp/SHA256SUMS")
[ -n "$want" ] || die "$name.tar.gz not listed in SHA256SUMS"
if command -v sha256sum >/dev/null 2>&1; then
  got=$(sha256sum "$tmp/$name.tar.gz" | awk '{ print $1 }')
elif command -v shasum >/dev/null 2>&1; then
  got=$(shasum -a 256 "$tmp/$name.tar.gz" | awk '{ print $1 }')
else
  die "need sha256sum or shasum to verify the download"
fi
[ "$got" = "$want" ] || die "checksum mismatch for $name.tar.gz (got $got, want $want)"

tar -xzf "$tmp/$name.tar.gz" -C "$tmp"
mkdir -p "$DIR"
# install via a temp name + rename so a running seitan isn't clobbered mid-write
cp "$tmp/$name/seitan" "$DIR/.seitan.new"
chmod 0755 "$DIR/.seitan.new"
mv -f "$DIR/.seitan.new" "$DIR/seitan"

echo "installed $DIR/seitan ($("$DIR/seitan" version 2>/dev/null || echo "$version"))"
case ":$PATH:" in
  *":$DIR:"*) ;;
  *) echo "note: $DIR is not on your PATH; add it, e.g. export PATH=\"$DIR:\$PATH\"" ;;
esac
