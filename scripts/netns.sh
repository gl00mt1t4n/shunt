#!/usr/bin/env bash
# shunt Build 1 topology (architecture.md §11): two namespaces joined by one veth pair.
#   shunt-tx: shunt-tx0 10.77.0.1/24  <->  shunt-rx: shunt-rx0 10.77.0.2/24
# Usage: sudo scripts/netns.sh create|status|destroy
set -euo pipefail

TX_NS=shunt-tx RX_NS=shunt-rx
TX_IF=shunt-tx0 RX_IF=shunt-rx0
TX_ADDR=10.77.0.1/24 RX_ADDR=10.77.0.2/24 RX_IP=10.77.0.2

die() { echo "netns.sh: $*" >&2; exit 3; }

[[ $EUID -eq 0 ]] || die "must run as root (sudo scripts/netns.sh ${1:-create})"
command -v ip >/dev/null || die "'ip' not found: install iproute2"

ns_exists() { ip netns list | grep -qE "^$1( |\$)"; }

destroy() {
    # Only ever deletes our two named namespaces; deleting a namespace removes its veth end.
    for ns in "$TX_NS" "$RX_NS"; do
        if ns_exists "$ns"; then ip netns delete "$ns"; fi
    done
}

create() {
    for ns in "$TX_NS" "$RX_NS"; do
        ns_exists "$ns" && die "namespace $ns already exists (run: sudo scripts/netns.sh destroy)"
    done
    # Any failure past this point removes the partial topology.
    trap 'echo "netns.sh: create failed, cleaning up" >&2; destroy; exit 3' ERR

    ip netns add "$TX_NS"
    ip netns add "$RX_NS"
    ip link add "$TX_IF" netns "$TX_NS" type veth peer name "$RX_IF" netns "$RX_NS"
    ip -n "$TX_NS" addr add "$TX_ADDR" dev "$TX_IF"
    ip -n "$RX_NS" addr add "$RX_ADDR" dev "$RX_IF"
    for pair in "$TX_NS:$TX_IF" "$RX_NS:$RX_IF"; do
        ip -n "${pair%%:*}" link set lo up
        ip -n "${pair%%:*}" link set "${pair#*:}" up
    done

    # Best effort: single queue on the receive side, GRO on the peer for veth native-XDP.
    if command -v ethtool >/dev/null; then
        ip netns exec "$RX_NS" ethtool -L "$RX_IF" rx 1 tx 1 2>/dev/null || true
        ip netns exec "$TX_NS" ethtool -K "$TX_IF" gro on 2>/dev/null || true
    else
        echo "netns.sh: warning: ethtool not found, skipping queue/GRO setup" >&2
    fi

    ip netns exec "$TX_NS" ping -c1 -W1 "$RX_IP" >/dev/null
    trap - ERR
    echo "created $TX_NS/$TX_IF $TX_ADDR <-> $RX_NS/$RX_IF $RX_ADDR (ping ok)"
}

status() {
    for pair in "$TX_NS:$TX_IF" "$RX_NS:$RX_IF"; do
        local ns=${pair%%:*} dev=${pair#*:}
        if ! ns_exists "$ns"; then echo "$ns: absent"; continue; fi
        echo "$ns: $(ip -n "$ns" -br addr show dev "$dev")"
        ip -n "$ns" link show dev "$dev" | grep -o 'prog/xdp.*' | sed "s/^/$ns: /" || true
    done
}

case "${1:-}" in
    create) create ;;
    status) status ;;
    destroy) destroy; echo "destroyed $TX_NS $RX_NS" ;;
    *) echo "usage: sudo $0 create|status|destroy" >&2; exit 2 ;;
esac
