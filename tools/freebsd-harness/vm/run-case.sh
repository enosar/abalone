#!/bin/sh
# Invoked only by guest DTrace; never run this script on the host.
set -u
case ${1-} in
    ''|*[!a-z0-9-]*) exit 125 ;;
esac
id=$1
shell=${2-}
case "$shell" in
    /bin/sh|/usr/local/bin/bash|/usr/local/bin/zsh) ;;
    *) exit 125 ;;
esac
ulimit -n 64 || exit 125
cd "/work/cases/$id" || exit 125
HOME="/work/cases/$id/home"
TMPDIR="/work/cases/$id/tmp"
XDG_CACHE_HOME="$HOME/.cache"
export HOME TMPDIR XDG_CACHE_HOME
/usr/bin/timeout -k 2 60 "$shell" "/work/payload/cases/$id.sh" </dev/null >"/work/logs/$id.stdout" 2>"/work/logs/$id.stderr"
rc=$?
printf '%s\n' "$rc" >"/work/status/$id"
exit 0
