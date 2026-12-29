#!/bin/sh
# Test VM only: an "internet" in a network namespace for TestVMEndToEnd. It owns the test target
# 203.0.113.10 and LAN host 10.99.0.2 (fd99::2 over IPv6), serves HTTP on both, and becomes the
# default route.
# Not a veth* name: the kill switch accepts those as container interfaces.
# "down" restores the default route through $GW. KEEP is an address that must stay routed through
# $GW, such as the SSH client's, or the session is cut off.
set -e
: "${GW:?set GW to the default gateway this machine uses now}"
if [ "$1" = down ]; then
	ip route replace default via "$GW"
	[ -n "$KEEP" ] && ip route del "$KEEP/32" 2>/dev/null
	kill "$(cat /run/vm-inet.pid 2>/dev/null)" 2>/dev/null || true
	# The namespace can outlive its name while something holds it; the veth pair must go regardless
	ip link del inet-up 2>/dev/null || true
	ip netns del inet 2>/dev/null || true
	exit 0
fi
[ -n "$KEEP" ] && ip route replace "$KEEP/32" via "$GW"
ip netns add inet
ip link add inet-up type veth peer name inet-dn netns inet
ip addr add 10.99.0.1/24 dev inet-up
ip link set inet-up up
ip -n inet addr add 10.99.0.2/24 dev inet-dn
ip -n inet addr add 203.0.113.10/32 dev lo
ip -n inet link set inet-dn up
ip -n inet link set lo up
ip -n inet route add default via 10.99.0.1
# Native IPv6 on the same link, without a default route: the end-to-end test adds one for the
# step that bypasses over IPv6
ip addr add fd99::1/64 dev inet-up nodad
ip -n inet addr add fd99::2/64 dev inet-dn nodad
ip -n inet -6 route add default via fd99::1
ip route replace default via 10.99.0.2 dev inet-up
ip netns exec inet python3 -m http.server 80 --directory /var/empty >/dev/null 2>&1 &
echo $! >/run/vm-inet.pid
sleep 1
