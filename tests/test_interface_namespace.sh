#!/usr/bin/env bash
# Network isolation is mandatory; no changes to the host's routes or interfaces.
set -euo pipefail
cd "$(dirname "$0")/.."
unshare --net bash -s <<'TEST'
set -euo pipefail
ip link add test-in type veth peer name peer-in
ip link add test-out type veth peer name peer-out
for dev in test-in peer-in test-out peer-out; do ip link set "$dev" up; done
ip addr add 192.0.2.10/24 dev test-in
ip addr add 198.51.100.10/24 dev test-out
ip route add default dev test-in
check() {
    python3 exitctl interface-plan 192.0.2.10 198.51.100.10 --json | python3 -c 'import json,sys; p=json.load(sys.stdin); assert p["route_status"] == sys.argv[1], p; assert p["applied"] is False' "$1"
}
check mismatch
# Pre-existing source-specific routing in this isolated lab only.
ip route add default dev test-out table 100
ip rule add from 198.51.100.10/32 table 100 priority 100
check match
echo 'Dual Interface: isolated kernel route checks passed'
TEST
