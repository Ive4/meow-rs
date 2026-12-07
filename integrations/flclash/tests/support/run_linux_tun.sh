#!/usr/bin/env bash
set -euo pipefail

if [[ $# -ne 1 || ! -x $1 || $EUID -ne 0 || ! -c /dev/net/tun ]]; then
    echo 'Run as root in an isolated Linux guest with /dev/net/tun and the compiled tun_routes test executable.' >&2
    exit 2
fi

test_executable=$(realpath "$1")
client="meow-tun-client-$$"
peer="meow-tun-peer-$$"
fixture=$(mktemp -d)
backup=/etc/resolv.conf.meow-backup
addresses=(10.19.0.10 10.19.0.11 10.19.0.12)
echo_pid=

cleanup() {
    if [[ -n $echo_pid ]]; then
        kill "$echo_pid" 2>/dev/null || true
        wait "$echo_pid" 2>/dev/null || true
    fi
    ip netns del "$client" 2>/dev/null || true
    ip netns del "$peer" 2>/dev/null || true
    rm -f "/etc/netns/$client/resolv.conf"
    rmdir "/etc/netns/$client" 2>/dev/null || true
    if cmp -s "$backup" "$fixture/resolv.conf"; then
        rm -f "$backup"
    fi
    rm -f "$fixture/ready" "$fixture/resolv.conf"
    rmdir "$fixture"
}

if [[ -e $backup ]]; then
    rmdir "$fixture"
    echo 'An existing TUN DNS backup is already present in this guest.' >&2
    exit 2
fi
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

ip netns add "$client"
ip netns add "$peer"
ip link add t19-uplink netns "$client" type veth peer name t19-peer netns "$peer"
ip -n "$client" link set lo up
ip -n "$peer" link set lo up
ip -n "$client" addr add 192.0.2.1/30 dev t19-uplink
ip -n "$peer" addr add 192.0.2.2/30 dev t19-peer
ip -n "$client" link set t19-uplink up
ip -n "$peer" link set t19-peer up
ip -n "$client" route add default via 192.0.2.2
for address in "${addresses[@]}"; do
    ip -n "$peer" addr add "$address/32" dev lo
done

# ip netns exec bind-mounts this resolver file in the client's mount namespace.
printf '%s\n' 'nameserver 192.0.2.2' > "$fixture/resolv.conf"
mkdir -p "/etc/netns/$client"
cp "$fixture/resolv.conf" "/etc/netns/$client/resolv.conf"

ip netns exec "$peer" python3 - "$fixture/ready" "${addresses[@]}" <<'PY' &
from contextlib import ExitStack
import pathlib
import socketserver
import sys
import threading


class TcpEcho(socketserver.BaseRequestHandler):
    def handle(self):
        while data := self.request.recv(4096):
            self.request.sendall(data)


class UdpEcho(socketserver.BaseRequestHandler):
    def handle(self):
        data, socket = self.request
        socket.sendto(data, self.client_address)


port = 17719
with socketserver.ThreadingTCPServer(("0.0.0.0", port), TcpEcho) as tcp, ExitStack() as listeners:
    for address in sys.argv[2:]:
        # Bind each UDP reply to the destination the client sent to.
        udp = listeners.enter_context(socketserver.UDPServer((address, port), UdpEcho))
        threading.Thread(target=udp.serve_forever, daemon=True).start()
    pathlib.Path(sys.argv[1]).touch()
    tcp.serve_forever()
PY
echo_pid=$!
for _ in {1..50}; do
    [[ -f $fixture/ready ]] && break
    kill -0 "$echo_pid"
    sleep 0.1
done
test -f "$fixture/ready"

ip netns exec "$client" env RUST_MIN_STACK="${RUST_MIN_STACK:-16777216}" \
    "$test_executable" --ignored --exact linux_tun::linux_tun_route_compatibility --nocapture --test-threads 1
