#!/usr/bin/env bash
# Run from the package root after exporting the patches and updating config.
set -euo pipefail
export LC_ALL=C

version=${1:?expected kernel version (e.g. 7.3.11)}
[[ $version =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]]
patches=(*.patch)
[[ -f ${patches[0]} ]]

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
printf "        '%s'\n" "${patches[@]}" > "$tmp/patches"
sed -e "s/^pkgver=.*/pkgver=$version/" -e 's/^pkgrel=.*/pkgrel=1/' \
    -e "/^source=(/,/)$/{ /'config'$/r $tmp/patches" \
    -e "/\\.patch'$/d; }" PKGBUILD > "$tmp/PKGBUILD"
# shellcheck source=PKGBUILD
source "$tmp/PKGBUILD"

# The first source is the kernel.org archive. All remaining sources are local.
digest=$(curl -fsSL --retry 3 "${source[0]%/*}/sha256sums.asc" |
  awk -v file="$_srcname.tar.xz" '$2 == file {print $1}')
[[ $digest =~ ^[0-9a-f]{64}$ ]] || { echo "Missing checksum for $_srcname.tar.xz" >&2; exit 1; }

{
  printf "sha256sums=('%s'" "$digest"
  sha256sum "${source[@]:1}" | while read -r sum _; do
    printf "\n            '%s'" "$sum"
  done
  printf ')\n'
} > "$tmp/sums"
sed -e "/^sha256sums=(/r $tmp/sums" -e '/^sha256sums=(/,/)$/d' "$tmp/PKGBUILD" > PKGBUILD
