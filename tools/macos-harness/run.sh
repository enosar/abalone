#!/bin/bash
# Native VM launcher only. No toolchain downloads, VM provisioning, or sudo.
set -euo pipefail

fail() { printf 'macos-harness: %s\n' "$*" >&2; exit 2; }
usage() {
    printf '%s\n' 'Usage: tools/macos-harness/run.sh --disposable-vm --out REPORT.json --scratch-parent EXISTING_APFS_DIRECTORY [--profile clt|xcode] [--mode smoke|matrix]'
}

# These checks precede Cargo, filesystem writes, and any fixture execution.
[ "$(/usr/bin/uname -s)" = Darwin ] || fail 'native execution requires macOS in a disposable VM; Linux supports the binary list/check commands only'
[ "$UID" -ne 0 ] && [ "$EUID" -ne 0 ] && [ "$UID" -eq "$EUID" ] || fail 'run as an ordinary non-root VM user; do not use sudo'

profile=clt
mode=smoke
out=
scratch=
ack=false
while [ "$#" -gt 0 ]; do
    case "$1" in
        --disposable-vm) ack=true; shift ;;
        --profile|--mode|--out|--scratch-parent)
            [ "$#" -ge 2 ] || fail "missing value for $1"
            case "$1" in
                --profile) profile=$2 ;;
                --mode) mode=$2 ;;
                --out) out=$2 ;;
                --scratch-parent) scratch=$2 ;;
            esac
            shift 2 ;;
        -h|--help) usage; exit 0 ;;
        *) fail "unknown argument: $1" ;;
    esac
done
[ "$ack" = true ] || fail 'explicit --disposable-vm is required; this acknowledgment does not prove isolation'
case "$profile" in clt|xcode) ;; *) fail 'profile must be clt or xcode' ;; esac
case "$mode" in smoke|matrix) ;; *) fail 'mode must be smoke or matrix' ;; esac
[ -n "$out" ] || fail '--out REPORT.json is required'
[ -n "$scratch" ] || fail '--scratch-parent EXISTING_APFS_DIRECTORY is required'

# Resolve this checkout without GNU readlink -f. A symlinked launcher is rejected
# rather than silently selecting a different checkout.
[ ! -L "${BASH_SOURCE[0]}" ] || fail 'invoke the launcher by its real checkout path, not a symlink'
script_dir=$(CDPATH= cd -- "$(/usr/bin/dirname -- "${BASH_SOURCE[0]}")" && pwd -P)
repo_root=$(CDPATH= cd -- "$script_dir/../.." && pwd -P)
manifest="$repo_root/tools/qemu-harness/vm/driver/Cargo.toml"
[ -f "$manifest" ] || fail 'standalone driver manifest is missing from this checkout'

# Preserve caller-relative report/scratch paths: Cargo is not run after chdir.
# All policy and native preflight checks remain in the Rust binary.
command -v cargo >/dev/null 2>&1 || fail 'install Rust and pre-populate Cargo dependencies before entering the offline VM; this launcher never downloads them'
export CARGO_NET_OFFLINE=true
exec cargo run --manifest-path "$manifest" --locked --offline --bin abalone-macos-audit -- run \
    --profile "$profile" --mode "$mode" --out "$out" --scratch-parent "$scratch" \
    --disposable-vm
