#!/usr/bin/env bash
set -euo pipefail

usage() {
    cat >&2 <<'EOF'
Usage: run-qemu.sh [--mode matrix|smoke|broken] [--out LOG] [--timeout SECONDS]

Requires the ABALONE_VM_QEMU, ABALONE_VM_MACHINE, ABALONE_VM_KERNEL,
ABALONE_VM_INITRAMFS, and ABALONE_VM_CONSOLE environment variables from the
Nix package (nix run .#qemu-harness).
EOF
    exit 2
}

mode=matrix
output=""
timeout_secs=3600
while [ "$#" -gt 0 ]; do
    case "$1" in
        --mode)
            [ "$#" -ge 2 ] || usage
            mode="$2"
            shift 2
            ;;
        --out|--log)
            [ "$#" -ge 2 ] || usage
            output="$2"
            shift 2
            ;;
        --timeout)
            [ "$#" -ge 2 ] || usage
            timeout_secs="$2"
            shift 2
            ;;
        -h|--help)
            usage
            ;;
        *)
            echo "unknown argument: $1" >&2
            usage
            ;;
    esac
done

case "$mode" in
    matrix|smoke|broken) ;;
    *)
        echo "invalid mode: $mode (expected matrix, smoke, or broken)" >&2
        exit 2
        ;;
esac

: "${ABALONE_VM_QEMU:?missing ABALONE_VM_QEMU}"
: "${ABALONE_VM_MACHINE:?missing ABALONE_VM_MACHINE}"
: "${ABALONE_VM_KERNEL:?missing ABALONE_VM_KERNEL}"
: "${ABALONE_VM_INITRAMFS:?missing ABALONE_VM_INITRAMFS}"
: "${ABALONE_VM_CONSOLE:?missing ABALONE_VM_CONSOLE}"

log="$(mktemp "${TMPDIR:-/tmp}/abalone-qemu.XXXXXX")"
if [ -n "$output" ]; then
    mkdir -p "$(dirname "$output")"
    log="$output"
    : > "$log"
else
    trap 'rm -f "$log"' EXIT
fi

set +e
timeout "$timeout_secs" "$ABALONE_VM_QEMU" \
    -machine "$ABALONE_VM_MACHINE" -cpu max -m 1024 -smp 2 \
    -nodefaults -no-user-config -display none -monitor none -serial stdio \
    -no-reboot -net none -nic none \
    -kernel "$ABALONE_VM_KERNEL" \
    -initrd "$ABALONE_VM_INITRAMFS" \
    -append "console=${ABALONE_VM_CONSOLE} rdinit=/init panic=-1 abalone_mode=${mode}" \
    2>&1 | tee "$log"
qemu_rc=${PIPESTATUS[0]}
set -e

if [ "$qemu_rc" -ne 0 ]; then
    echo "qemu-harness: QEMU exited with status $qemu_rc" >&2
    exit "$qemu_rc"
fi
if ! grep -q "=== ABALONE_VM_DONE mode=${mode} rc=0 ===" "$log"; then
    echo "qemu-harness: guest did not report successful completion for mode=$mode" >&2
    exit 1
fi
