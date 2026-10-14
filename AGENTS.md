# shunt: kernel-bypass market-data path

A C++ market-data receiver. An XDP program diverts UDP feed packets into an AF_XDP socket; user space parses updates, tracks sequence gaps, and maintains state without the normal socket receive path.
Proof: replay the same traffic through shunt and a plain UDP-socket receiver; compare loss, throughput, and p50/p99 latency.

## Build 1 — ship without zero-copy

- Runs on this laptop over a veth pair between network namespaces: native XDP, AF_XDP **copy mode**.
- Complete, working, measured product before any zero-copy work starts.
- Claims are copy-mode only; never claim zero-copy for Build 1.

## Build 2 — zero-copy completion

- Same receiver, bound with `XDP_ZEROCOPY`. No rewrite: Build 1's design must not block this.
- Verify the zero-copy path in a local QEMU/KVM guest with virtio-net (guest kernel ≥ 6.13). The host still copies here, so this proves the code path, not hardware speed.
- Optional: measure real zero-copy throughput on a cloud VM with a supporting NIC (Google Cloud gVNIC preferred).

## Environment facts (checked 2026-10-11)

- Kernel 7.2.8 with XDP sockets, BPF, BPF JIT, and BTF enabled; clang, bpftool, gcc, cmake, libbpf 1.7.0 installed; libxdp and QEMU not installed.
- Only NIC is Intel Wi-Fi (`iwlwifi`): no native XDP, no zero-copy. `/dev/kvm` is available.
- Loading XDP programs needs root.

KG hub: `gl00m-agent-brain/AI-CS/dev/Shunt.md`.
