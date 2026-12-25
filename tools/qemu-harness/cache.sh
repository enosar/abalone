#!/usr/bin/env bash
set -euo pipefail

# Populate a Nix binary cache with the complete QEMU harness closure.
# Usage: tools/qemu-harness/cache.sh <cache-url-or-path>
# Example: tools/qemu-harness/cache.sh file:///var/cache/abalone-qemu
#
# The URL is passed directly to `nix copy --to`; s3://, ssh-ng://, http:// and
# file:// destinations supported by Nix all work when configured normally.
cache="${1:-${ABALONE_QEMU_NIX_CACHE:-}}"
if [ -z "$cache" ]; then
    echo "usage: $0 <cache-url-or-path> (or set ABALONE_QEMU_NIX_CACHE)" >&2
    exit 2
fi

cd "$(dirname "$0")/../.."
mapfile -t roots < <(nix build --no-link --print-out-paths \
    .#qemu-harness .#qemu-harness-image .#qemu-harness-vm-packages)
mapfile -t closure < <(nix path-info -r "${roots[@]}" | sort -u)

echo "Copying ${#closure[@]} store paths to $cache" >&2
nix copy --to "$cache" "${closure[@]}"
echo "Cached QEMU harness closure in $cache" >&2
