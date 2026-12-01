#!/bin/sh
# Owner-only launch primitive for the synthetic shadow worker.
# Invoke from a protected service definition with a dedicated UID/GID and a
# fixed, owner-installed absolute entrypoint. This is not an installer or a
# credential provider. No caller/request input may choose the command.
set -eu
[ "$(/usr/bin/id -u)" = 0 ] || exit 1
[ "$#" -ge 3 ] || exit 1
uid="$1"
gid="$2"
shift 2
for identity in "$uid" "$gid"; do
    case "$identity" in
        ''|0*|*[!0-9]*) exit 1 ;;
    esac
done
case "$1" in
    /*) ;;
    *) exit 1 ;;
esac
# Fresh, unnamed namespace: no persistent named namespace to join.
# The root owner is trusted; ordinary processes may not join or alter it.
# The IPv4 TCP relay is loopback-only. Deny foreign socket-owner UIDs even
# if a different unprivileged UID has been placed in this same namespace.
# Same-UID exclusivity, trusted standard I/O and post-launch descriptor
# non-transfer remain service obligations.
# If any setup step fails, do not execute the worker.
exec /usr/bin/env -i PATH=/usr/bin:/bin /usr/bin/unshare --net -- /bin/sh -eu -c '
    /usr/sbin/ip link set lo up
    uid="$1"
    gid="$2"
    shift 2
    /usr/sbin/iptables -w 5 -A OUTPUT -o lo -p tcp -m owner ! --uid-owner "$uid" -j REJECT --reject-with tcp-reset
    exec /usr/bin/setpriv --reuid="$uid" --regid="$gid" --clear-groups \
        --no-new-privs --bounding-set=-all --inh-caps=-all --ambient-caps=-all \
        /usr/bin/python3 -I -S -c "
import os
import stat
import sys
# Reject live sockets even when inherited as standard I/O. The installed
# supervisor must still supply owner-controlled non-database stdio channels.
# Exit with a distinct status without writing to an untrusted descriptor.
if any(stat.S_ISSOCK(os.fstat(fd).st_mode) for fd in range(3)):
    sys.exit(78)
# Close every inherited descriptor above standard I/O before worker exec.
# /proc includes descriptors above a subsequently lowered RLIMIT_NOFILE.
os.closerange(3, max(map(int, os.listdir(\"/proc/self/fd\"))) + 1)
os.execv(sys.argv[1], sys.argv[1:])
" "$@"
' gasha-shadow-netns "$uid" "$gid" "$@"
