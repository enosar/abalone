#!/usr/bin/env bash
set -euo pipefail

usage() {
    cat <<'EOF'
Usage: freebsd-harness [--mode smoke|matrix] [--out LOG] [--timeout SECONDS]

Boot a disposable FreeBSD 14.4 amd64 live CD and audit BSD shell probes.
Defaults: matrix, 14400 seconds, 2048 MiB RAM, one CPU, QEMU TCG on Linux.
No writable disks, network NICs, host shares, or guest command input.
HTTP fixtures use guest loopback only; no host port forwarding.
Denied probes intentionally execute for audit; Cedar is not OS enforcement.

Use nix run .#freebsd-harness -- [OPTIONS] to supply pinned dependencies.
--out retains the serial log; otherwise a temporary log is removed on exit.
--timeout must be a positive whole number of seconds.
EOF
}

argument_error() {
    printf 'freebsd-harness: %s\n' "$1" >&2
    usage >&2
    exit 2
}

mode=matrix
output=""
timeout_secs=14400
while [ "$#" -gt 0 ]; do
    case "$1" in
        --mode)
            [ "$#" -ge 2 ] || argument_error 'missing value for --mode'
            mode=$2
            shift 2
            ;;
        --out)
            [ "$#" -ge 2 ] && [ -n "$2" ] || argument_error 'missing value for --out'
            output=$2
            shift 2
            ;;
        --timeout)
            [ "$#" -ge 2 ] || argument_error 'missing value for --timeout'
            timeout_secs=$2
            shift 2
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *) argument_error "unknown argument: $1" ;;
    esac
done

case "$mode" in
    smoke|matrix) ;;
    *) argument_error "invalid mode: $mode (expected smoke or matrix)" ;;
esac
[[ "$timeout_secs" =~ ^[1-9][0-9]*$ ]] || argument_error 'invalid --timeout (expected positive whole seconds)'

: "${ABALONE_FREEBSD_QEMU:?run through nix run .#freebsd-harness}"
: "${ABALONE_FREEBSD_ANALYZER:?missing host analyzer}"
case "$mode" in
    smoke)
        : "${ABALONE_FREEBSD_SMOKE_IMAGE:?missing smoke image}"
        : "${ABALONE_FREEBSD_SMOKE_PAYLOAD:?missing smoke payload}"
        image=$ABALONE_FREEBSD_SMOKE_IMAGE
        payload=$ABALONE_FREEBSD_SMOKE_PAYLOAD
        ;;
    matrix)
        : "${ABALONE_FREEBSD_MATRIX_IMAGE:?missing matrix image}"
        : "${ABALONE_FREEBSD_MATRIX_PAYLOAD:?missing matrix payload}"
        image=$ABALONE_FREEBSD_MATRIX_IMAGE
        payload=$ABALONE_FREEBSD_MATRIX_PAYLOAD
        ;;
esac
memory=${ABALONE_FREEBSD_MEMORY:-2048}
[[ "$memory" =~ ^[1-9][0-9]*$ ]] || argument_error 'ABALONE_FREEBSD_MEMORY must be positive MiB'
[ -r "$image" ] || argument_error "unreadable guest ISO: $image"
[ -r "$payload/expectations.tsv" ] || argument_error "missing payload manifest: $payload"
[ -x "$ABALONE_FREEBSD_QEMU" ] || argument_error 'QEMU executable is unavailable'
[ -x "$ABALONE_FREEBSD_ANALYZER" ] || argument_error 'host analyzer executable is unavailable'

if [ -n "$output" ]; then
    mkdir -p -- "$(dirname -- "$output")"
    log=$output
    : > "$log"
else
    log=$(mktemp "${TMPDIR:-/tmp}/abalone-freebsd.XXXXXX")
    trap 'rm -f -- "$log"' EXIT
fi

printf '=== ABALONE_FREEBSD_HOST_START mode=%s memory_mib=%s timeout=%s ===\n' "$mode" "$memory" "$timeout_secs"
printf 'freebsd-harness: serial log: %s\n' "$log"
# A single read-only optical device is the entire guest filesystem. TCG
# deliberately avoids /dev/kvm, works on aarch64 Linux too, and offers no
# passthrough. stdin is /dev/null so serial cannot become a guest command UI.
set +e
timeout --signal=TERM --kill-after=10s "${timeout_secs}s" "$ABALONE_FREEBSD_QEMU" \
    -machine pc,accel=tcg -cpu max -smp 1 -m "$memory" \
    -nodefaults -no-user-config -display none -monitor none -serial stdio \
    -no-reboot -net none -nic none -boot order=d,strict=on \
    -drive "file=${image},format=raw,if=ide,index=2,media=cdrom,readonly=on" \
    < /dev/null 2>&1 | tee -- "$log"
statuses=("${PIPESTATUS[@]}")
set -e
if [ "${statuses[0]}" -ne 0 ]; then
    printf 'freebsd-harness: QEMU/timeout exited with status %s\n' "${statuses[0]}" >&2
    exit "${statuses[0]}"
fi
if [ "${statuses[1]}" -ne 0 ]; then
    printf 'freebsd-harness: serial logging failed with status %s\n' "${statuses[1]}" >&2
    exit "${statuses[1]}"
fi
if ! LC_ALL=C grep -Eq "^=== ABALONE_FREEBSD_DONE mode=${mode} rc=0 ==="$'\r?$' "$log"; then
    printf 'freebsd-harness: missing successful guest completion for mode=%s\n' "$mode" >&2
    exit 1
fi
# Only the companion executable runs on the host; corpus shell scripts never do.
"$ABALONE_FREEBSD_ANALYZER" analyze "$payload" "$log"
printf '=== ABALONE_FREEBSD_HOST_DONE mode=%s rc=0 ===\n' "$mode"
