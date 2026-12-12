# shunt

A kernel-bypass market-data receiver in C++20. An XDP program filters UDP feed packets at the driver hook and redirects them into an AF_XDP socket, so user space parses updates, tracks sequence gaps, and maintains book state without going through the normal socket receive path.

The claim is measured, not assumed: the same seeded traffic is replayed through shunt and through a plain UDP-socket receiver, and both report loss, throughput, p50/p99 latency, and a state checksum that must match.

## Status

Build 1 runs AF_XDP in copy mode over a veth pair between two network namespaces. It makes no zero-copy or physical-NIC claims.

| Milestone | What | State |
|---|---|---|
| M0 | CMake build, pass-all XDP program | done |
| M1 | Wire codec, seeded event generator, sequence tracker, market state, selftest | done |
| M2 | Deterministic paced UDP replayer (`sendmmsg` batches, absolute-deadline pacing) | done |
| M3 | Network namespace topology | done |
| M4 | UDP-socket baseline receiver | done |
| M5 | XDP feed-port filter and native-mode libbpf loader | done |
| M6 | AF_XDP ring engine and receiver | in progress |
| M7 | End-to-end smoke test | planned |
| M8 | Benchmark sweep (2 receivers × 5 rates × 5 runs) | planned |

Build 2 binds the same receiver with `XDP_ZEROCOPY` and verifies the path in a QEMU/KVM guest with virtio-net.

## Baseline so far

UDP-socket receiver, unpinned, 10,000 events at 50k packets/s over veth: no loss, p50 ≈ 123 µs, p99 ≈ 264 µs. Native XDP attaches on veth (`xdp`, not `xdpgeneric`) on Linux 7.x.

## Design

- **Wire format:** a fixed 40-byte big-endian payload (sequence, origin timestamp, instrument, price, quantity, side), encoded and decoded field by field. No packed structs or unaligned casts.
- **AF_XDP without libxdp:** UMEM and the fill, completion, RX, and TX rings are implemented directly against `linux/if_xdp.h`. libbpf only loads the BPF object, attaches XDP, and reads maps.
- **Deterministic input:** a seeded generator replaces trace files, so every run replays an identical event stream and both receivers must end with the same state checksum.
- **Loss is data:** the benchmark sweeps fixed send rates with CPU pinning and records loss instead of failing on it. The smoke test treats any loss at 50k pps as a real failure.

See [`architecture.md`](architecture.md) for the full spec.

## Build

Needs Linux with XDP sockets and BTF enabled, clang (BPF target), CMake ≥ 3.20, libbpf, libelf, zlib, and kernel API headers.

```sh
cmake -S . -B build && cmake --build build
ctest --test-dir build        # core selftest
```

## Run the UDP baseline

Loading XDP and creating namespaces needs root.

```sh
sudo scripts/netns.sh create  # shunt-tx 10.77.0.1 <-> shunt-rx 10.77.0.2

sudo ip netns exec shunt-rx build/shunt-recv --mode udp --bind 10.77.0.2 --port 7777 \
  --instruments 64 --expected-count 10000 --idle-timeout-ms 2000 --max-runtime-ms 30000

sudo ip netns exec shunt-tx build/shunt-replay --destination 10.77.0.2 --port 7777 \
  --count 10000 --seed 1 --instruments 64 --rate-pps 50000

sudo scripts/netns.sh destroy
```

The receiver prints one `RESULT` line with packet counts, gap events, p50/p99 latency, and the state checksum.

## Layout

```text
bpf/shunt_kern.bpf.c     XDP feed filter, redirects into the XSK map
include/shunt/           wire format, core types, AF_XDP and BPF ABI headers
src/core.cpp             codec, generator, sequence tracking, market state
src/af_xdp.cpp           UMEM, rings, libbpf loader
src/recv_main.cpp        shunt-recv
src/replay_main.cpp      shunt-replay
tests/core_selftest.cpp  selftest
scripts/netns.sh         veth topology
```
