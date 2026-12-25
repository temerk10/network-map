#!/usr/bin/env bash
# Build the Linux download, network-map-linux.zip, from the last commit.
# Usage: ./make_linux_package.sh [OUTPUT_FOLDER]    (default: dist)
set -euo pipefail

root=$(cd "$(dirname "$(readlink -f "$0")")" && pwd)
mkdir -p "${1:-$root/dist}"
out=$(cd "${1:-$root/dist}" && pwd)

# .gitattributes leaves the Windows parts out.
git -C "$root" archive --format=zip --prefix=network-map/ -o "$out/network-map-linux.zip" HEAD
echo "$out/network-map-linux.zip"
