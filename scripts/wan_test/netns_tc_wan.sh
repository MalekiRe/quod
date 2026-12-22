#!/usr/bin/env bash
# =============================================================================
# Quod Real Linux Kernel WAN / NetEm / nftables Symmetric CGNAT Test Harness
#
# Companion to rootless `wan_udp_proxy.py` + `run_wan_suite.py` for hosts with
# root / CAP_NET_ADMIN. Builds a real multi-namespace Linux kernel topology:
#
#   [quod-n1] (10.10.1.10) --veth--> [quod-nat1] (nft Symmetric CGNAT: 198.51.100.21) --\
#   [quod-n2] (10.10.2.10) --veth--> [quod-nat2] (nft Symmetric CGNAT: 198.51.100.22) ---+--> [quod-wan br-wan]
#   [quod-n3] (198.51.100.30, impaired WAN direct) --------------------------------------/       |
#   [quod-relay] (198.51.100.10, public relay/seed) ---------------------------------------------/
#
# Features:
#   - Real Linux `tc qdisc netem` (200ms RTT = 100ms each way +/- 20ms jitter,
#     configurable packet loss, reordering, duplication) + `tbf` bandwidth cap
#   - Real MTU clamping (`mtu 1280`)
#   - Real `nftables` RFC 4787 Symmetric CGNAT (`masquerade fully-random` +
#     stateful conntrack dropping all unsolicited inbound UDP packets!)
#   - Live `partition` / `heal` 100% drop injection for partition-recovery tests
# =============================================================================

set -euo pipefail

ONE_WAY_MS="${ONE_WAY_MS:-100}"
JITTER_MS="${JITTER_MS:-20}"
LOSS_PCT="${LOSS_PCT:-5}"
REORDER_PCT="${REORDER_PCT:-3}"
DUP_PCT="${DUP_PCT:-0.5}"
BW_MBPS="${BW_MBPS:-20}"
MTU="${MTU:-1280}"

NS_LIST=(quod-wan quod-relay quod-nat1 quod-nat2 quod-n1 quod-n2 quod-n3)

die() {
    echo "[netns_tc_wan] ERROR: $*" >&2
    exit 1
}

require_root_and_tools() {
    if [[ "${EUID:-$(id -u)}" -ne 0 ]]; then
        die "Must run as root (or with CAP_NET_ADMIN). For rootless testing, use scripts/wan_test/run_wan_suite.py."
    fi
    for cmd in ip tc nft; do
        command -v "$cmd" >/dev/null 2>&1 || die "Required command not found: $cmd"
    done
}

apply_netem() {
    local ns="$1"
    local dev="$2"
    local delay_ms="$3"
    local jitter_ms="$4"
    local loss_pct="$5"
    local reorder_pct="$6"
    local dup_pct="$7"
    local bw_mbps="$8"

    ip netns exec "$ns" tc qdisc del dev "$dev" root 2>/dev/null || true
    # Root TBF bandwidth shaper + child NetEm impairment queue
    # Note: 64kb burst (>= 20mbit / HZ=250 = 10 KB) avoids Linux TBF token starvation.
    ip netns exec "$ns" tc qdisc add dev "$dev" root handle 1: tbf \
        rate "${bw_mbps}mbit" burst 64kb latency 400ms
    ip netns exec "$ns" tc qdisc add dev "$dev" parent 1:1 handle 10: netem \
        delay "${delay_ms}ms" "${jitter_ms}ms" distribution normal \
        loss "${loss_pct}%" \
        reorder "${reorder_pct}%" 50% \
        duplicate "${dup_pct}%"
}

setup_symmetric_cgnat() {
    local nat_ns="$1"
    local wan_if="$2"
    local lan_if="$3"

    ip netns exec "$nat_ns" sysctl -qw net.ipv4.ip_forward=1
    ip netns exec "$nat_ns" sysctl -qw net.ipv4.conf.all.rp_filter=0
    ip netns exec "$nat_ns" nft -f - <<EOF
flush ruleset
table ip quod_cgnat {
    chain postrouting {
        type nat hook postrouting priority srcnat; policy accept;
        oifname "${wan_if}" masquerade fully-random
    }
    chain forward {
        type filter hook forward priority filter; policy drop;
        iifname "${lan_if}" oifname "${wan_if}" accept
        iifname "${wan_if}" oifname "${lan_if}" ct state established,related accept
        iifname "${wan_if}" counter drop
    }
    chain input {
        type filter hook input priority filter; policy drop;
        iifname "lo" accept
        iifname "${lan_if}" accept
        iifname "${wan_if}" ct state established,related accept
        iifname "${wan_if}" counter drop
    }
}
EOF
}

teardown() {
    for ns in "${NS_LIST[@]}"; do
        ip netns del "$ns" 2>/dev/null || true
    done
    echo "[netns_tc_wan] Torn down all quod-* network namespaces."
}

setup() {
    require_root_and_tools
    teardown >/dev/null 2>&1 || true

    for ns in "${NS_LIST[@]}"; do
        ip netns add "$ns"
        ip netns exec "$ns" ip link set lo up
    done

    # Central WAN bridge in quod-wan
    ip netns exec quod-wan ip link add name br-wan type bridge
    ip netns exec quod-wan ip link set br-wan mtu "$MTU" up
    ip netns exec quod-wan ip addr add 198.51.100.1/24 dev br-wan

    # Helper to attach a namespace to br-wan
    connect_wan() {
        local ns="$1"
        local host_if="$2"
        local br_if="$3"
        local cidr="$4"
        ip link add "$host_if" mtu "$MTU" type veth peer name "$br_if" mtu "$MTU"
        ip link set "$host_if" netns "$ns"
        ip link set "$br_if" netns quod-wan
        ip netns exec quod-wan ip link set "$br_if" master br-wan up
        ip netns exec "$ns" ip addr add "$cidr" dev "$host_if"
        ip netns exec "$ns" ip link set "$host_if" up
    }

    connect_wan quod-relay eth-wan veth-relay 198.51.100.10/24
    connect_wan quod-nat1  eth-wan veth-nat1  198.51.100.21/24
    connect_wan quod-nat2  eth-wan veth-nat2  198.51.100.22/24
    connect_wan quod-n3    eth-wan veth-n3    198.51.100.30/24

    # LAN links behind CGNAT 1 and CGNAT 2
    ip link add eth-n1 mtu "$MTU" type veth peer name eth-lan1 mtu "$MTU"
    ip link set eth-n1 netns quod-n1
    ip link set eth-lan1 netns quod-nat1
    ip netns exec quod-nat1 ip addr add 10.10.1.1/24 dev eth-lan1
    ip netns exec quod-nat1 ip link set eth-lan1 up
    ip netns exec quod-n1 ip addr add 10.10.1.10/24 dev eth-n1
    ip netns exec quod-n1 ip link set eth-n1 up
    ip netns exec quod-n1 ip route add default via 10.10.1.1

    ip link add eth-n2 mtu "$MTU" type veth peer name eth-lan2 mtu "$MTU"
    ip link set eth-n2 netns quod-n2
    ip link set eth-lan2 netns quod-nat2
    ip netns exec quod-nat2 ip addr add 10.10.2.1/24 dev eth-lan2
    ip netns exec quod-nat2 ip link set eth-lan2 up
    ip netns exec quod-n2 ip addr add 10.10.2.10/24 dev eth-n2
    ip netns exec quod-n2 ip link set eth-n2 up
    ip netns exec quod-n2 ip route add default via 10.10.2.1

    # Configure Symmetric CGNAT (nftables masquerade fully-random + strict conntrack)
    setup_symmetric_cgnat quod-nat1 eth-wan eth-lan1
    setup_symmetric_cgnat quod-nat2 eth-wan eth-lan2

    # Apply kernel tc netem + tbf shaping on WAN edges (each direction = ONE_WAY_MS -> 2x RTT)
    apply_netem quod-relay eth-wan "$ONE_WAY_MS" "$JITTER_MS" "$LOSS_PCT" "$REORDER_PCT" "$DUP_PCT" "$BW_MBPS"
    apply_netem quod-nat1  eth-wan "$ONE_WAY_MS" "$JITTER_MS" "$LOSS_PCT" "$REORDER_PCT" "$DUP_PCT" "$BW_MBPS"
    apply_netem quod-nat2  eth-wan "$ONE_WAY_MS" "$JITTER_MS" "$LOSS_PCT" "$REORDER_PCT" "$DUP_PCT" "$BW_MBPS"
    apply_netem quod-n3    eth-wan "$ONE_WAY_MS" "$JITTER_MS" "$LOSS_PCT" "$REORDER_PCT" "$DUP_PCT" "$BW_MBPS"

    echo "[netns_tc_wan] Topology ready:"
    echo "  quod-relay : 198.51.100.10 (public WAN relay/seed)"
    echo "  quod-n1    : 10.10.1.10    (behind Symmetric CGNAT quod-nat1 198.51.100.21)"
    echo "  quod-n2    : 10.10.2.10    (behind Symmetric CGNAT quod-nat2 198.51.100.22)"
    echo "  quod-n3    : 198.51.100.30 (public impaired WAN node)"
    echo "  Impairment : ${ONE_WAY_MS}ms +/- ${JITTER_MS}ms one-way (~$((ONE_WAY_MS * 2))ms RTT), ${LOSS_PCT}% loss, ${REORDER_PCT}% reorder, ${DUP_PCT}% dup, ${BW_MBPS}Mbps, MTU ${MTU}B"
}

partition() {
    require_root_and_tools
    local target_ns="${1:-quod-n3}"
    ip netns exec "$target_ns" nft -f - <<'EOF'
table ip quod_partition {
    chain input {
        type filter hook input priority -10; policy accept;
        iifname != "lo" counter drop
    }
    chain forward {
        type filter hook forward priority -10; policy accept;
        iifname != "lo" counter drop
    }
    chain output {
        type filter hook output priority -10; policy accept;
        oifname != "lo" counter drop
    }
}
EOF
    echo "[netns_tc_wan] Partitioned namespace '${target_ns}' (100% WAN drop active)."
}

heal() {
    require_root_and_tools
    local target_ns="${1:-quod-n3}"
    ip netns exec "$target_ns" nft delete table ip quod_partition 2>/dev/null || true
    echo "[netns_tc_wan] Healed partition on namespace '${target_ns}'."
}

status() {
    require_root_and_tools
    echo "=== Active Quod Network Namespaces ==="
    ip netns list | grep '^quod-' || echo "(none)"
    for ns in quod-relay quod-nat1 quod-nat2 quod-n3; do
        if ip netns list | grep -q "^${ns}\b"; then
            echo "--- ${ns} tc qdisc ---"
            ip netns exec "$ns" tc -s qdisc show dev eth-wan || true
        fi
    done
    for ns in quod-nat1 quod-nat2; do
        if ip netns list | grep -q "^${ns}\b"; then
            echo "--- ${ns} nftables CGNAT counters ---"
            ip netns exec "$ns" nft list ruleset || true
        fi
    done
}

print_run_instructions() {
    local bin="${1:-/home/malek/Projects/quod/target/bin/quod-cpu}"
    cat <<EOF
[netns_tc_wan] Example live Quod invocation across kernel namespaces:
  1) Start relay in quod-relay:
     ip netns exec quod-relay ${bin} relay --listen 198.51.100.10:4001 --network testnet
  2) Start CGNAT-isolated Node 1 in quod-n1:
     ip netns exec quod-n1 ${bin} node --network testnet --p2p 10.10.1.10:4001 \\
       --rpc 127.0.0.1:8545 --datadir /tmp/quod-netns-n1 --bootstrap 198.51.100.10:4001 --no-dht --block-interval-secs 2
  3) Start CGNAT-isolated Node 2 in quod-n2:
     ip netns exec quod-n2 ${bin} node --network testnet --p2p 10.10.2.10:4001 \\
       --rpc 127.0.0.1:8545 --datadir /tmp/quod-netns-n2 --bootstrap 198.51.100.10:4001 --no-dht
  4) Start WAN Node 3 in quod-n3:
     ip netns exec quod-n3 ${bin} node --network testnet --p2p 198.51.100.30:4001 \\
       --rpc 127.0.0.1:8545 --datadir /tmp/quod-netns-n3 --bootstrap 198.51.100.10:4001 --no-dht
  5) Inject 15s partition & heal:
     $0 partition quod-n3 && sleep 15 && $0 heal quod-n3
EOF
}

usage() {
    echo "Usage: $0 {setup|partition [ns]|heal [ns]|status|run-guide [quod-bin]|teardown}"
    echo "Env vars: ONE_WAY_MS=100 JITTER_MS=20 LOSS_PCT=5 REORDER_PCT=3 DUP_PCT=0.5 BW_MBPS=20 MTU=1280"
}

case "${1:-}" in
    setup)     setup ;;
    partition) partition "${2:-quod-n3}" ;;
    heal)      heal "${2:-quod-n3}" ;;
    status)    status ;;
    run-guide) print_run_instructions "${2:-}" ;;
    teardown)  require_root_and_tools; teardown ;;
    *)         usage; exit 1 ;;
esac
