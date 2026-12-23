#!/usr/bin/env bash
# Install one secret scanner, pinned and checked against the sha256 written here.
#   bash scripts/ci/install_scanner.sh betterleaks|trufflehog [dir, default ~/.local/bin]
# To move a version, change it and its sha256 together (the release page shows it).
set -euo pipefail

dest="${2:-$HOME/.local/bin}"
case "${1:-}" in
    betterleaks)
        url="https://github.com/betterleaks/betterleaks/releases/download/v2.0.3/betterleaks_2.0.3_linux_x64.tar.gz"
        sha="08300905d9c526a19712779ba05084a734ed9fdcc633da72a8ec4a708a6ba2ac" ;;
    trufflehog)
        url="https://github.com/trufflesecurity/trufflehog/releases/download/v3.101.0/trufflehog_3.101.0_linux_amd64.tar.gz"
        sha="6e23e5a51c4be627243c31300c3b00f0aa8582d8de691c6be1d0a0b4e4108b67" ;;
    *)  echo "Usage: $0 betterleaks|trufflehog [dir]" >&2; exit 2 ;;
esac

tgz="$(mktemp)"
trap 'rm -f "$tgz"' EXIT
curl -fsSL --retry 3 -o "$tgz" "$url"
echo "$sha  $tgz" | sha256sum -c --quiet -
mkdir -p "$dest"
tar -xzf "$tgz" -C "$dest" "$1"
"$dest/$1" --version
