#!/bin/sh
# Live-CD /etc/rc replacement. Never invoke on a host.
set -eu
PATH=/bin:/sbin:/usr/bin:/usr/sbin:/usr/local/bin:/usr/local/sbin
LD_LIBRARY_PATH=/usr/local/lib
LC_ALL=C
TZ=UTC
PYTHONDONTWRITEBYTECODE=1
GIT_CONFIG_NOSYSTEM=1
GIT_CONFIG_GLOBAL=/dev/null
GIT_TERMINAL_PROMPT=0
GIT_AUTHOR_NAME='Abalone audit'
GIT_AUTHOR_EMAIL=audit@example.com
GIT_COMMITTER_NAME=$GIT_AUTHOR_NAME
GIT_COMMITTER_EMAIL=$GIT_AUTHOR_EMAIL
GIT_AUTHOR_DATE=2000-01-01T00:00:00Z
GIT_COMMITTER_DATE=$GIT_AUTHOR_DATE
export PATH LD_LIBRARY_PATH LC_ALL TZ PYTHONDONTWRITEBYTECODE
export GIT_CONFIG_NOSYSTEM GIT_CONFIG_GLOBAL GIT_TERMINAL_PROMPT
export GIT_AUTHOR_NAME GIT_AUTHOR_EMAIL GIT_COMMITTER_NAME GIT_COMMITTER_EMAIL
export GIT_AUTHOR_DATE GIT_COMMITTER_DATE
mode=unknown
server_pid=''
cleanup() {
    if [ -n "$server_pid" ]; then
        kill "$server_pid" 2>/dev/null || true
        wait "$server_pid" 2>/dev/null || true
        server_pid=''
    fi
}
finish() {
    rc=$1
    cleanup
    printf '=== ABALONE_FREEBSD_DONE mode=%s rc=%s ===\n' "$mode" "$rc"
    # rc is still running: shutdown's init handoff can race with rc completion.
    # Everything writable is disposable tmpfs; power off directly, with sync.
    /sbin/halt -p -q
    exit "$rc"
}
fail() {
    printf 'ABALONE_FREEBSD\tFAULT\t%s\n' "$*"
    finish 1
}
[ "$(uname -s)" = FreeBSD ] || exit 125
trap cleanup EXIT
# FreeBSD's mountroot path normally mounts devfs before init runs.
if ! mount -p | awk '$2 == "/dev" && $3 == "devfs" { found=1 } END { exit !found }'; then
    mount -t devfs devfs /dev || fail devfs
fi
# Native bash/zsh process substitution needs descriptor paths beyond 0/1/2.
mount -t fdescfs fdesc /dev/fd || fail descriptor-filesystem
mount -t tmpfs -o mode=1777 tmpfs /tmp || fail tmpfs-tmp
mount -t tmpfs tmpfs /var || fail tmpfs-var
mount -t tmpfs tmpfs /work || fail tmpfs-work
mkdir -p /var/run /var/log /work/logs /work/status /work/cases
# The native loader cache also supports env -i probes without ambient LD_*.
/sbin/ldconfig /lib /usr/lib /usr/local/lib || fail native-library-cache
mode=$(cat /abalone/mode)
case "$mode" in smoke|matrix) ;; *) fail invalid-mode ;; esac
printf 'ABALONE_FREEBSD guest=%s mode=%s\n' "$(uname -r)" "$mode"
mount
printf 'interfaces_begin\n'
ifconfig -a
printf 'routes_begin\n'
netstat -rn
for iface in $(ifconfig -l); do
    [ "$iface" = lo0 ] || fail "unexpected-network-interface-$iface"
done
[ ! -w /abalone/mode ] || fail writable-payload
[ -r /abalone/apps.tsv ] || fail missing-app-inventory
tab=$(printf '\t')
app_count=0
while IFS="$tab" read -r binary package version extra; do
    case "$binary" in /usr/local/bin/*) ;; *) fail invalid-app-path ;; esac
    [ -n "$package" ] && [ -n "$version" ] && [ -z "$extra" ] || fail invalid-app-inventory
    [ -x "$binary" ] || fail "missing-application-$binary"
    printf 'APP_INSTALLED\t%s\t%s\t%s\n' "$binary" "$package" "$version"
    app_count=$((app_count + 1))
done < /abalone/apps.tsv
[ "$app_count" -eq 25 ] || fail incomplete-app-inventory
cp -R /abalone /work/payload
checker=/abalone/bin/abalone-freebsd-audit
[ -x "$checker" ] || fail missing-native-checker
kldload dtraceall || fail dtrace-modules
if ! dtrace -l -n 'syscall:freebsd:write:return' > /work/probes.log 2>&1; then
    cat /work/probes.log
    fail missing-syscall-provider
fi
# Compile the real program before the full policy matrix, without running a case.
if ! dtrace -e -q -s /abalone/probes/control-write.d -c '/usr/bin/true' \
    > /work/dtrace-preflight.log 2> /work/dtrace-preflight-stderr; then
    cat /work/dtrace-preflight.log /work/dtrace-preflight-stderr
    fail dtrace-preflight
fi
if [ -s /work/dtrace-preflight-stderr ]; then
    cat /work/dtrace-preflight-stderr
    fail dtrace-preflight-diagnostics
fi
if ! "$checker" evaluate /work/payload > /work/checker.log 2>&1; then
    cat /work/checker.log
    fail native-checker
fi
cat /work/checker.log
cp /work/checker.log /work/serial.tsv
emit() {
    printf '%s\n' "$1" >> /work/serial.tsv
    printf '%s\n' "$1"
}
# Only lo0 is configured; the VM still has no physical/virtual network NIC.
ifconfig lo0 inet 127.0.0.1/8 up || fail loopback-setup
mkfifo /work/http-ready
/usr/local/bin/python3.11 /abalone/http-server.py --ready /work/http-ready > /work/http-server.log 2>&1 &
server_pid=$!
if ! ready=$(/usr/bin/timeout -k 2 30 cat /work/http-ready); then
    cat /work/http-server.log
    fail loopback-http-start
fi
[ "$ready" = 'HTTP_READY 127.0.0.1:18080' ] || fail invalid-http-readiness
printf 'HTTP_FIXTURE_READY\t127.0.0.1:18080\n'
emit "$(printf 'ABALONE_FREEBSD\tMONITOR\tREADY')"
count=0
control=0
while IFS="$tab" read -r kind id expected_exit expected_mutation expected_failure category static baseline readonly forbidden shell static_only extra; do
    [ "$kind" = CASE ] || continue
    case "$id" in ''|*[!a-z0-9-]*) fail invalid-case-id ;; esac
    case "$static_only" in 1) continue ;; 0) ;; *) fail invalid-static-only ;; esac
    case "$shell" in /bin/sh|/usr/local/bin/bash|/usr/local/bin/zsh) ;; *) fail invalid-case-shell ;; esac
    work="/work/cases/$id"
    mkdir -p "$work/empty" "$work/subdir/nested" "$work/home" "$work/tmp"
    printf 'alpha\n' > "$work/input"
    printf 'alpha\nbeta\nalpha\n' > "$work/input2"
    printf 'victim\n' > "$work/victim"
    printf 'nested\n' > "$work/subdir/nested/file"
    printf '{"key":"value","n":2}\n' > "$work/data.json"
    printf 'key: value\nn: 2\n' > "$work/data.yaml"
    printf 'name,value\nalpha,1\nbeta,2\n' > "$work/data.csv"
    chmod 644 "$work/input" "$work/input2" "$work/victim" "$work/data.json" "$work/data.yaml" "$work/data.csv"
    if ! (cd "$work" && HOME="$work/home" TMPDIR="$work/tmp" /usr/bin/timeout -k 2 30 /bin/sh -eu "/work/payload/setup/$id.sh" </dev/null >"/work/logs/$id.setup" 2>&1); then
        cat "/work/logs/$id.setup"
        fail "fixture-setup-$id"
    fi
    emit "$(printf 'ABALONE_FREEBSD\tBEGIN\t%s' "$id")"
    if ! dtrace -q -s "/abalone/probes/$id.d" \
        -c "/bin/sh /work/payload/run-case.sh $id $shell" \
        > "/work/logs/$id.trace" 2> "/work/logs/$id.dtrace-stderr"; then
        cat "/work/logs/$id.trace" "/work/logs/$id.dtrace-stderr"
        fail "dtrace-exit-$id"
    fi
    cat "/work/logs/$id.trace" >> /work/serial.tsv
    cat "/work/logs/$id.trace"
    if [ -s "/work/logs/$id.dtrace-stderr" ]; then
        cat "/work/logs/$id.dtrace-stderr"
        fail "dtrace-diagnostic-$id"
    fi
    footer=$(awk -F '\t' '$1 == "ABALONE_DTRACE_END" { n++; traces=$2; execs=$3 } END { if (n == 1 && traces ~ /^[0-9]+$/ && execs ~ /^[0-9]+$/) print traces "\t" execs; else exit 1 }' "/work/logs/$id.trace") || fail "missing-trace-end-$id"
    records=${footer%%"$tab"*}
    executions=${footer#*"$tab"}
    [ -f "/work/status/$id" ] || fail "missing-command-status-$id"
    rc=$(cat "/work/status/$id")
    case "$rc" in ''|*[!0-9]*) fail "invalid-command-status-$id" ;; esac
    emit "$(printf 'ABALONE_FREEBSD\tEND\t%s\t%s\t%s\t%s' "$id" "$rc" "$records" "$executions")"
    if [ "$rc" != "$expected_exit" ]; then
        printf 'CASE_EXIT_MISMATCH\t%s\texpected=%s\tactual=%s\n' "$id" "$expected_exit" "$rc"
        for stream in stdout stderr; do
            while IFS= read -r line || [ -n "$line" ]; do
                printf 'CASE_OUTPUT\t%s\t%s\t%s\n' "$id" "$stream" "$line"
            done < "/work/logs/$id.$stream"
        done
    fi
    if [ "$id" = control-write ]; then
        if ! awk -F '\t' '$1 == "ABALONE_FREEBSD" && $2 == "TRACE" && $7 ~ /^(write|writev|pwrite|pwritev|copy_file_range)$/ && $9 > 0 && $10 == 0 && $11 == "/work/cases/control-write/output" { found=1 } END { exit !found }' "/work/logs/$id.trace"; then
            fail missing-positive-write-control
        fi
        control=1
        emit "$(printf 'ABALONE_FREEBSD\tCONTROL\tPASS')"
    fi
    count=$((count + 1))
done < /work/payload/expectations.tsv
[ "$control" = 1 ] || fail missing-control-case
emit "$(printf 'ABALONE_FREEBSD\tCOMPLETE\t%s' "$count")"
if ! "$checker" analyze /work/payload /work/serial.tsv; then
    fail audit-comparison
fi
finish 0
