#!/bin/bash
export PATH=/bin
export LC_ALL=C
export HOME=/root
export TMPDIR=/tmp
mode=matrix
for arg in $(cat /proc/cmdline 2>/dev/null); do
    case "$arg" in
        abalone_mode=*) mode="${arg#abalone_mode=}" ;;
    esac
done
case "$mode" in
    smoke)
        export ABALONE_CASE_LIMIT="${ABALONE_CASE_LIMIT:-60}"
        export ABALONE_POLICY_LIMIT="${ABALONE_POLICY_LIMIT:-10}"
        ;;
    broken|matrix) ;;
    *)
        echo "ABALONE_VM_UNKNOWN_MODE mode=$mode"
        exit 2
        ;;
esac
echo "=== ABALONE_VM_BOOT ==="
echo "mode=$mode"
echo "kernel=$(uname -s) release=$(uname -r) arch=$(uname -m)"
echo "id=$(id)"
echo "net_devices_begin"; ls -1 /sys/class/net 2>/dev/null; echo "net_devices_end"
echo "routes_begin"; cat /proc/net/route 2>/dev/null; echo "routes_end"
echo "interfaces_begin"; cat /proc/net/dev 2>/dev/null; echo "interfaces_end"
if [ "$mode" = "broken" ]; then
    /bin/abalone-vm-driver broken
else
    /bin/abalone-vm-driver
fi
rc=$?
echo "=== ABALONE_VM_DONE mode=$mode rc=$rc ==="
exit $rc
