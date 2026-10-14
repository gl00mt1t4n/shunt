# shunt Build 1 — architecture and execution plan

## Context

Build 1 is a complete, measured market-data receiver using AF_XDP in forced copy mode over a veth pair between two Linux network namespaces. The receiver must parse a deterministic UDP feed, detect sequence gaps, update an in-memory market state, and report packet loss, throughput, and p50/p99 latency against a plain UDP-socket receiver processing the same replayed traffic. Build 1 must not claim zero-copy, native-NIC performance, or hardware acceleration; the laptop uses a veth/generic-XDP topology and the AF_XDP socket is opened with `XDP_COPY`.

The repository currently contains only `AGENTS.md`; no implementation conventions or existing code can be reused. The current machine facts that shape the implementation are: libbpf 1.7.0, clang, bpftool, gcc, CMake, and Linux AF_XDP UAPI headers are available; libxdp and both `bpf/xsk.h` and `xdp/xsk.h` are absent; the kernel supports XDP sockets and BPF; XDP setup requires root. Therefore the AF_XDP ring implementation must use the kernel UAPI in `linux/if_xdp.h` directly, while libbpf is used for BPF object loading, XDP attachment, and map access.

This file is the decision-complete execution spec. In plan mode it is stored at `local://build-1-architecture-plan.md`; the eventual repository architecture artifact is `architecture.md`. Do not implement code, create namespaces, install dependencies, attach XDP, or run the benchmark as part of planning.

## Approach

### 1. Establish the repository layout and build contract

Create the following tree. Do not add a framework, external runtime, configuration language, or new dependency for any item below.

```text
CMakeLists.txt
cmake/FindShuntDependencies.cmake
architecture.md
bpf/shunt_kern.bpf.c
include/shunt/bpf_abi.h
include/shunt/protocol.hpp
include/shunt/sequence.hpp
include/shunt/state.hpp
include/shunt/metrics.hpp
include/shunt/trace.hpp
include/shunt/processor.hpp
include/shunt/cli.hpp
src/protocol.cpp
src/sequence.cpp
src/state.cpp
src/metrics.cpp
src/trace.cpp
src/processor.cpp
src/cli.cpp
src/af_xdp.cpp
src/udp_receiver.cpp
src/receiver_main.cpp
src/tracegen_main.cpp
src/replay_main.cpp
tests/core_selftest.cpp
scripts/netns.sh
scripts/build1-smoke.sh
scripts/build1-benchmark.sh
```

Use C++20 for user space and C11-compatible C for the BPF program. Build all user-space targets with warnings enabled (`-Wall -Wextra -Wpedantic -Wconversion -Wshadow`) and `-O2` for Release. Build the BPF object with clang's BPF target and `-O2 -g`.

Define these CMake targets:

- `shunt_core` static library from protocol, sequence, state, metrics, trace, processor, and CLI sources.
- `shunt-recv` from `receiver_main.cpp`, `udp_receiver.cpp`, and `af_xdp.cpp`, linked to `shunt_core`, libbpf, libelf, zlib, and pthread.
- `shunt-tracegen` from `tracegen_main.cpp`, linked to `shunt_core`.
- `shunt-replay` from `replay_main.cpp`, linked to `shunt_core` and pthread.
- `shunt-core-selftest` from `tests/core_selftest.cpp`, linked to `shunt_core`.
- `shunt_kern` as the generated BPF object at `${CMAKE_BINARY_DIR}/bpf/shunt_kern.bpf.o`.

CMake must fail during configuration with an actionable message if `pkg-config` cannot find libbpf, libelf, or zlib, if the compiler cannot target BPF, or if `<linux/if_xdp.h>` is unavailable. Do not silently switch to libxdp or another AF_XDP implementation. Pass the absolute generated BPF object path to `shunt-recv` through the benchmark script's `--bpf-object` argument; do not make the executable guess relative paths.

Every target must have a stable build-tree path so verification can use exact commands:

```text
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build -j
ctest --test-dir build --output-on-failure
```

### 2. Freeze the wire protocol and trace format before writing receivers

Implement protocol code without packed C structs or unaligned casts. Encode and decode every integer explicitly in network byte order. The UDP payload is exactly 40 bytes:

| Offset | Size | Field | Encoding |
|---:|---:|---|---|
| 0 | 2 | magic | bytes `0x53 0x48` (`SH`) |
| 2 | 1 | version | `1` |
| 3 | 1 | kind | `1` = book quote update |
| 4 | 8 | sequence | unsigned 64-bit big-endian, starts at `1` |
| 12 | 8 | origin timestamp | unsigned 64-bit `CLOCK_MONOTONIC_RAW` nanoseconds written by the replayer |
| 20 | 4 | instrument id | unsigned 32-bit big-endian, range `[0, instruments)` |
| 24 | 8 | price ticks | signed 64-bit big-endian, non-negative in generated traffic |
| 32 | 4 | quantity | unsigned 32-bit big-endian, non-zero |
| 36 | 1 | side | `1` = bid, `2` = ask |
| 37 | 3 | reserved | zero; decoder rejects non-zero values |

Define in `include/shunt/protocol.hpp`:

```cpp
struct WireUpdate {
    std::uint64_t sequence;
    std::uint64_t origin_ns;
    std::uint32_t instrument_id;
    std::int64_t price_ticks;
    std::uint32_t quantity;
    std::uint8_t side;
};

enum class ParseResult : std::uint8_t {
    ok,
    wrong_size,
    bad_magic,
    bad_version,
    bad_kind,
    bad_reserved,
    bad_side,
    bad_value,
};

ParseResult decode_wire(std::span<const std::byte> payload,
                        std::uint32_t instrument_count,
                        WireUpdate& out) noexcept;
void encode_wire(const WireUpdate& update,
                 std::span<std::byte, 40> output) noexcept;
```

`decode_wire` must require exactly 40 bytes, reject every invalid field above, and reject an instrument id greater than or equal to `instrument_count`. `origin_ns == 0` is syntactically valid but produces a latency-invalid counter instead of a negative or fabricated latency. The parser must never throw.

Define a logical trace record separate from the wire timestamp:

```cpp
struct TraceRecord {
    std::uint64_t sequence;
    std::uint32_t instrument_id;
    std::int64_t price_ticks;
    std::uint32_t quantity;
    std::uint8_t side;
};
```

The trace file format is a fixed binary format named `SHNTTRC1`:

- Header: 32 bytes. Bytes 0–7 are ASCII `SHNTTRC1`; bytes 8–9 are big-endian version `1`; bytes 10–11 are big-endian record size `32`; bytes 12–19 are big-endian event count; bytes 20–27 are big-endian generator seed; bytes 28–31 are zero.
- Each record: 32 bytes. Sequence at 0–7, instrument id at 8–11, kind at 12 (`1`), side at 13 (`1` or `2`), reserved bytes 14–15 zero, price at 16–23, quantity at 24–27, reserved bytes 28–31 zero.

`TraceReader` must validate the header, record size, count, file length, and all reserved bytes before exposing records. Truncated, oversized, or malformed files are setup errors, not partial runs. `TraceWriter` writes to a temporary sibling path and renames only after the complete file is flushed; if a temporary path cannot be created, return an error without overwriting an existing trace.

### 3. Implement the deterministic core processor

Create `shunt_core` as the only shared behavior between the UDP and AF_XDP receivers. The two ingress implementations must not duplicate parsing, sequence logic, state mutation, checksum calculation, or metric definitions.

#### Sequence tracker

Define in `include/shunt/sequence.hpp`:

```cpp
enum class SequenceDisposition : std::uint8_t {
    first,
    contiguous,
    gap,
    late_or_duplicate,
};

struct SequenceStats {
    std::uint64_t first_sequence = 0;
    std::uint64_t last_sequence = 0;
    std::uint64_t accepted = 0;
    std::uint64_t gap_events = 0;
    std::uint64_t missing_sequences = 0;
    std::uint64_t late_or_duplicate = 0;
};

class SequenceTracker {
public:
    SequenceDisposition observe(std::uint64_t sequence) noexcept;
    const SequenceStats& stats() const noexcept;
};
```

Rules are exact: the first sequence is accepted and has no gap; a sequence equal to `last + 1` is accepted as contiguous; a sequence greater than `last + 1` is accepted, increments `gap_events`, and adds `sequence - last - 1` to `missing_sequences`; a sequence less than or equal to `last` increments `late_or_duplicate` and is not accepted into market state. Guard the `last + 1` comparison against `UINT64_MAX` by treating `UINT64_MAX` as a gap-free accepted terminal sequence and every later value as impossible/late.

#### Market state

Define in `include/shunt/state.hpp`:

```cpp
struct QuoteState {
    std::int64_t bid_price_ticks = 0;
    std::uint32_t bid_quantity = 0;
    std::int64_t ask_price_ticks = 0;
    std::uint32_t ask_quantity = 0;
};

class MarketState {
public:
    explicit MarketState(std::uint32_t instrument_count);
    void apply(const WireUpdate& update) noexcept;
    std::uint64_t checksum() const noexcept;
    std::uint32_t instrument_count() const noexcept;
};
```

Allocate the fixed vector of `QuoteState` objects once at startup. `apply` updates only the side named by the update. The single receiver thread owns the state; do not add locks or atomics to the hot path. `checksum()` computes FNV-1a over instrument id, bid price, bid quantity, ask price, and ask quantity in ascending instrument order using explicit little-endian bytes. The checksum is a comparison oracle, not a cryptographic integrity claim.

#### Metrics and processor

Define `Metrics` with fixed counters and one preallocated latency vector. The receiver CLI supplies `--expected-count`; reserve exactly that many latency samples before entering the hot loop. If no expected count is supplied, reserve zero and append samples normally; this mode is for manual operation, not benchmark claims.

Required counters:

```text
packets_seen
bytes_seen
valid_updates
invalid_payloads
latency_invalid
late_or_duplicate
state_updates
gap_events
missing_sequences
first_sequence
last_sequence
first_receive_ns
last_receive_ns
```

Required final values:

```text
active_window_ns
p50_latency_ns
p99_latency_ns
state_checksum
```

Latency uses `receive_ns - origin_ns` only when both are non-zero and receive time is not earlier than origin time. Percentiles use the sorted nearest-rank indices `samples[(n - 1) * 50 / 100]` and `samples[(n - 1) * 99 / 100]`; report `-1` if there are no valid samples. Use `CLOCK_MONOTONIC_RAW` for every receive timestamp and for replay origin timestamps.

Define in `include/shunt/processor.hpp`:

```cpp
class FeedProcessor {
public:
    FeedProcessor(std::uint32_t instrument_count,
                  std::uint64_t expected_count);
    void process(std::span<const std::byte> payload,
                 std::uint64_t receive_ns) noexcept;
    const Metrics& metrics() const noexcept;
    const SequenceStats& sequence_stats() const noexcept;
    std::uint64_t state_checksum() const noexcept;
};
```

`process` increments packet and byte counters, decodes the datagram, records invalid payloads, applies sequence disposition, records latency for syntactically valid updates, and applies accepted updates. It must not allocate, log, or throw after construction. A late/duplicate update is valid and contributes to latency but does not change state.

### 4. Implement deterministic trace generation

`shunt-tracegen` must create a reproducible trace with this CLI:

```text
shunt-tracegen --output PATH --count N --seed S --instruments N
```

All options are required except `--seed`, which defaults to `1`; reject zero count, zero instruments, invalid integers, and output paths that are directories. Generate sequence `1 + index`. For each record use `std::mt19937_64(seed)` and consume the generator in this order: instrument id modulo `instruments`, price `100000 + (next % 100000)`, quantity `1 + (next % 1000)`, side `1 + (next & 1)`. Set kind to `1` in the file record. Write and validate the exact header/count described above.

The generator must print one line to stdout after success:

```text
TRACE path=... count=... seed=... instruments=...
```

The generated trace is the only source of logical events for benchmark runs. The replay process may change only the wire origin timestamp; it must not regenerate or reorder logical records.

### 5. Implement the replay sender

`shunt-replay` reads a validated trace and sends UDP datagrams to one IPv4 destination. CLI:

```text
shunt-replay --trace PATH --destination IPv4 --port PORT [--rate-pps N]
```

`--rate-pps 0` means send as fast as the blocking socket permits. For a non-zero rate, schedule each batch against an absolute `CLOCK_MONOTONIC_RAW` deadline; never sleep a relative duration that accumulates drift. Use a batch of 32 datagrams with `sendmmsg` when available through the Linux headers, falling back to a loop of `sendto` only if the platform headers do not expose `sendmmsg`; the fallback must print `sender_batching=disabled` so the benchmark records it. Build each 40-byte payload with the trace record and an origin timestamp taken immediately before the corresponding batch send. Preserve record order.

Bind the sender socket to the namespace's source interface address supplied by the OS route. Do not use connected UDP because the error behavior differs between runs; use `sendmmsg`/`sendto` with the explicit destination address. Retry `EINTR`; treat any other send error or partial `sendmmsg` result as a runtime error after reporting sent count.

Output exactly one summary line on success:

```text
REPLAY sent=... elapsed_ns=... send_pps=... rate_pps=...
```

The replay tool must support `--dry-run` for trace validation without opening a socket. `--dry-run` prints the header values and exits zero; it does not claim packets were sent.

### 6. Implement the plain UDP baseline receiver

Use one `shunt-recv` binary with `--mode udp`. `src/udp_receiver.cpp` owns the normal socket path; it must call `socket(AF_INET, SOCK_DGRAM|SOCK_CLOEXEC, 0)`, bind the configured address and port, and receive with `recvfrom` into one preallocated 2048-byte buffer. Do not use AF_XDP helpers, `recvmmsg`, or a second batching optimization in the baseline; the comparison is against the ordinary per-datagram UDP receive path.

Required receiver CLI:

```text
shunt-recv --mode udp \
  --bind IPv4 --port PORT --instruments N \
  --expected-count N --idle-timeout-ms N --max-runtime-ms N
```

`--expected-count` is used only for metric preallocation and may be zero for manual runs. The receiver prints:

```text
READY receiver=udp bind=... port=...
```

only after bind succeeds. Stop behavior is deterministic: SIGINT/SIGTERM sets a `sig_atomic_t` flag; after the first successfully received datagram, an idle poll/recv timeout of `--idle-timeout-ms` ends the run; `--max-runtime-ms` is a hard wall-clock limit from successful bind and protects zero-packet runs. A timeout is a normal completed run, not an error. Socket setup, bind, invalid CLI, and unexpected receive errors are runtime/setup errors.

For each datagram, capture `CLOCK_MONOTONIC_RAW` immediately after `recvfrom` returns and pass the exact received length to `FeedProcessor`. The UDP receiver reports `mode=udp_socket` and all shared metrics.

### 7. Implement the direct AF_XDP UAPI ring engine

Because libxdp and its headers are absent, implement the minimum single-queue receive engine in `src/af_xdp.cpp` against `<linux/if_xdp.h>` and standard Linux syscalls. Do not copy libxdp's full abstraction layer and do not add a dependency.

Define an internal `AfXdpSocket` with this lifecycle:

1. Validate interface name, queue `0`, frame size, and power-of-two ring sizes.
2. Allocate page-aligned UMEM with `posix_memalign`; use `frame_size=2048`, `frame_count=4096`, `headroom=0`, and `XDP_UMEM_UNALIGNED_CHUNK_FLAG` disabled. Register it with `setsockopt(fd, SOL_XDP, XDP_UMEM_REG, ...)`.
3. Create an AF_XDP socket with `socket(AF_XDP, SOCK_RAW|SOCK_CLOEXEC, 0)`.
4. Configure only `XDP_RX_RING` with `rx_ring_size=2048` and `XDP_UMEM_FILL_RING` with `fill_ring_size=4096`; do not create a TX or completion ring because Build 1 receives only.
5. Request `XDP_MMAP_OFFSETS`, map the RX and fill rings at `XDP_PGOFF_RX_RING` and `XDP_UMEM_PGOFF_FILL_RING`, and implement the producer/consumer indices with acquire/release atomic loads and stores. Ring entries are `struct xdp_desc` for RX and `__u64` frame addresses for fill.
6. Fill all 4096 frame addresses before bind. Every recycled RX descriptor must return its address to the fill ring before publishing the new fill producer index.
7. Bind `sockaddr_xdp{AF_XDP, XDP_COPY | XDP_USE_NEED_WAKEUP, ifindex, queue=0, shared_umem_fd=0}`. `XDP_COPY` is mandatory; never retry with `XDP_ZEROCOPY`.
8. Expose the socket fd, RX consumer access, frame data address, frame length, ring recycling, `poll`, and `getsockopt(XDP_STATISTICS)` through small methods used only by the AF_XDP receiver.
9. On shutdown, stop polling, unmap rings, close the socket, and free UMEM. Cleanup must run when BPF setup fails after AF_XDP setup.

The RX loop must process up to 64 descriptors per iteration, call `FeedProcessor::process` for each descriptor, then release the RX consumer index and recycle every frame. Reject descriptors with `options & XDP_PKT_CONTD` because Build 1 supports only single-buffer packets; count them as invalid AF_XDP descriptors and recycle them. Use `poll(fd, timeout)` and retry `EINTR`. A poll timeout participates in the idle/max-runtime stop policy. Never busy-spin after a timeout.

At shutdown, read `XDP_STATISTICS` and expose `rx_dropped`, `rx_invalid_descs`, `rx_ring_full`, and `rx_fill_ring_empty_descs` in the result. These are kernel AF_XDP counters and must be distinguished from feed sequence gaps.

The direct ring code needs a focused self-check for ring index arithmetic: power-of-two masking, empty/full calculations, and wraparound at `UINT32_MAX`. Keep this check in the core selftest or a small internal assertion path; do not create a generic ring framework.

### 8. Implement the XDP BPF program and its ABI

Define `include/shunt/bpf_abi.h` with UAPI-sized types:

```c
#define SHUNT_XSK_MAX_QUEUES 64
#define SHUNT_CONFIG_KEY 0

struct shunt_bpf_config {
    __u16 udp_dst_port;
    __u16 reserved;
};

struct shunt_bpf_cpu_stats {
    __u64 packets_seen;
    __u64 ipv4_udp_packets;
    __u64 redirect_attempts;
    __u64 passed_packets;
};
```

Implement `bpf/shunt_kern.bpf.c` with these maps:

- `xsks_map`: `BPF_MAP_TYPE_XSKMAP`, key `__u32`, value `__u32`, `max_entries=64`.
- `config_map`: `BPF_MAP_TYPE_ARRAY`, one entry keyed by `SHUNT_CONFIG_KEY`, value `struct shunt_bpf_config`.
- `stats_map`: `BPF_MAP_TYPE_PERCPU_ARRAY`, one entry keyed by `SHUNT_CONFIG_KEY`, value `struct shunt_bpf_cpu_stats`.

Implement `SEC("xdp") int shunt_xdp(struct xdp_md *ctx)`:

1. Load `data` and `data_end` and bounds-check Ethernet before dereferencing.
2. Accept only Ethernet `ETH_P_IP` with no VLAN parsing. For non-IPv4 traffic, increment `passed_packets` and return `XDP_PASS`.
3. Bounds-check `struct iphdr`, require IPv4 version 4, require `ihl >= 5`, compute the IP header end, and bounds-check it.
4. Require `IPPROTO_UDP`, bounds-check `struct udphdr`, and compare the destination port in network order with `config_map[0].udp_dst_port`.
5. For nonmatching UDP, increment `passed_packets` and return `XDP_PASS`.
6. For matching UDP, increment `ipv4_udp_packets`, increment `redirect_attempts`, and return `bpf_redirect_map(&xsks_map, ctx->rx_queue_index, XDP_PASS)`.

The program must not parse the feed payload. Any UDP packet that reaches the selected destination port is eligible for AF_XDP; user space owns protocol validation. Use `bpf_printk` nowhere in the hot path. Include the GPL license string. Compile for the host's BPF target with the installed kernel headers and run the verifier/load step in the integration smoke test.

### 9. Implement BPF loading, map wiring, and the AF_XDP receiver mode

`src/receiver_main.cpp` must select exactly one mode: `udp` or `af_xdp`. The AF_XDP mode CLI is:

```text
shunt-recv --mode af_xdp \
  --interface IFACE --queue 0 --port PORT \
  --bpf-object PATH --instruments N --expected-count N \
  --idle-timeout-ms N --max-runtime-ms N \
  [--frame-count 4096] [--frame-size 2048]
```

Use libbpf only for these operations:

1. `bpf_object__open_file` on the explicit BPF object path.
2. Find `shunt_xdp`, `xsks_map`, `config_map`, and `stats_map` by exact names; missing names are setup errors.
3. Load the object and obtain map/program fds.
4. Write `config_map[0].udp_dst_port = htons(port)` and zero reserved bytes.
5. Attach `shunt_xdp` to the interface with `bpf_program__attach_xdp(ifindex, XDP_FLAGS_SKB_MODE)`. Build 1 requires generic/SKB XDP on veth; do not silently retry native mode.
6. Update `xsks_map[queue=0]` with the AF_XDP socket fd using `bpf_map_update_elem(..., BPF_ANY)`.
7. Read and sum `stats_map[0]` across possible CPUs at shutdown before destroying the link/object.

Setup order must be: resolve ifindex; create AF_XDP socket and fill rings; open/load BPF; write config; attach generic XDP; update XSK map; print `READY receiver=af_xdp interface=... ifindex=... queue=0 mode=copy`; enter the receive loop. If any step fails, unwind all completed steps, detach the link, close the object, close the socket, unmap rings, and return a setup error. Do not pin maps or links in bpffs.

The result line must include `xdp_packets_seen`, `xdp_ipv4_udp_packets`, `xdp_redirect_attempts`, and `xdp_passed_packets`, plus the AF_XDP socket statistics. The expected successful relationship in the controlled feed is `xdp_ipv4_udp_packets == xdp_redirect_attempts == packets_seen` for the feed packets, with unrelated packets absent from the topology.

### 10. Implement shared output, CLI validation, and process lifecycle

Use one CLI parser in `src/cli.cpp` for the receiver and tools. Reject unknown options, missing values, duplicate options, negative values, overflow, zero ports, invalid IPv4 addresses, and contradictory timeout values. Print usage to stderr and return exit code `2` for CLI errors.

Use these exit codes consistently:

```text
0  completed run or successful utility operation
2  CLI/format validation error
3  setup error (socket, interface, BPF object, namespace prerequisite)
4  runtime error (unexpected syscall, sender failure, receiver failure)
5  verification mismatch in a script
```

All receiver summaries must print one machine-readable line to stdout after shutdown:

```text
RESULT receiver=... mode=... packets_seen=... bytes_seen=... valid_updates=... invalid_payloads=... latency_invalid=... late_or_duplicate=... state_updates=... gap_events=... missing_sequences=... first_sequence=... last_sequence=... active_window_ns=... p50_latency_ns=... p99_latency_ns=... state_checksum=... xdp_packets_seen=... xdp_ipv4_udp_packets=... xdp_redirect_attempts=... xdp_passed_packets=... af_xdp_rx_dropped=... af_xdp_rx_invalid_descs=... af_xdp_rx_ring_full=... af_xdp_rx_fill_ring_empty_descs=...
```

Use `-` for fields that do not apply to UDP mode. Keep human-readable errors on stderr. Flush the READY line before polling so shell orchestration cannot race the receiver.

### 11. Add the network-namespace topology script

Implement `scripts/netns.sh` with subcommands `create`, `status`, and `destroy`. It requires root and the `ip` command; if either is missing, print the exact prerequisite and exit `3`. Use fixed names:

```text
namespaces: shunt-tx, shunt-rx
veths:      shunt-tx0, shunt-rx0
addresses:  10.77.0.1/24 in shunt-tx
            10.77.0.2/24 in shunt-rx
feed port:  9000
queue:      0
```

`create` must fail rather than mutate an existing topology. Create the namespaces, create the veth pair in the root namespace, move one endpoint into each namespace, set both links and loopbacks up, assign addresses, and install the connected route. Verify with `ip netns exec ... ip -br addr` and a ping from `shunt-tx` to `10.77.0.2`. `status` prints the namespace/interface/address state. `destroy` removes only the two named namespaces; it must refuse any other name and tolerate an already absent namespace.

The script must not manipulate the host's physical Wi-Fi interface. Build 1 attaches XDP only to `shunt-rx0` inside `shunt-rx` using generic/SKB mode.

### 12. Add the core self-test before network integration

`tests/core_selftest.cpp` is a single executable using `assert`-style checks and no test framework. It must cover observable behavior, not source text or trivial forwarding:

1. Encode a valid `WireUpdate`, decode it, and compare every field.
2. Reject wrong length, wrong magic, wrong version, wrong kind, non-zero reserved bytes, invalid side, out-of-range instrument, and zero quantity.
3. Observe sequence values `10, 11, 14, 13, 14` and verify first/contiguous/gap/late dispositions, one gap event, two missing sequences, and two late/duplicate observations.
4. Apply bid and ask updates to two instruments and verify the resulting checksum changes deterministically.
5. Write a trace, read it back, and verify header values and every record; separately verify truncated and bad-reserved trace files fail.
6. Verify latency percentile indices for a known five-sample vector.
7. Verify direct AF_XDP ring index arithmetic at empty, one-item, full, and 32-bit wraparound boundaries if the ring helpers are exposed to the test target.

The test must finish with `core_selftest: PASS` and exit zero. Any assertion failure exits nonzero.

### 13. Add an end-to-end Build 1 smoke script

Implement `scripts/build1-smoke.sh` as a bounded root-required integration scenario. It must not create a second implementation of namespace or receiver logic; call `netns.sh`, `shunt-tracegen`, `shunt-recv`, and `shunt-replay`.

Exact sequence:

1. Require `sudo`/root, built binaries, BPF object, and a clean named topology. Call `netns.sh create`; install an EXIT trap that calls `netns.sh destroy` and kills any receiver child.
2. Generate a trace with `--count 10000 --seed 1 --instruments 32`.
3. Start `shunt-recv --mode udp` inside `shunt-rx`, wait up to 5 seconds for the exact READY line, run replay from `shunt-tx` to `10.77.0.2:9000`, and wait for RESULT.
4. Repeat with `--mode af_xdp --interface shunt-rx0 --queue 0 --bpf-object ...`.
5. Compare both results: valid update count equals the sender count, missing sequences and late/duplicate count are zero, and state checksums are equal. If the veth drops packets, report the exact counters and exit `5`; do not hide loss by changing expected counts.
6. Verify the AF_XDP READY line says `mode=copy`, the XDP object attached successfully, and `xdp_ipv4_udp_packets == xdp_redirect_attempts`.

Use temporary logs under `${TMPDIR:-/tmp}/shunt-smoke.<pid>` and remove them in the EXIT trap. Do not write logs into the repository.

### 14. Add the repeatable benchmark harness

Implement `scripts/build1-benchmark.sh` with explicit options:

```text
--count N
--seed S
--instruments N
--runs N
--rate-pps N
--trace PATH (optional; otherwise create a temporary trace)
```

Defaults: count `100000`, seed `1`, instruments `1024`, runs `3`, rate `0`. The script must reject zero values, use one trace for every run and both receiver modes, and record the exact trace header. For each run, execute baseline and AF_XDP in the same namespace topology, alternating mode order on each run (`udp` first on odd runs, `af_xdp` first on even runs) to avoid one fixed order. Wait for each READY line, run the same replay command, wait for receiver termination, and parse exactly one REPLAY and one RESULT line.

Write CSV to stdout with this header:

```text
run,receiver,mode,count,sent,packets_seen,valid_updates,invalid_payloads,late_or_duplicate,gap_events,missing_sequences,active_window_ns,p50_latency_ns,p99_latency_ns,state_checksum,send_elapsed_ns,send_pps,xdp_packets_seen,xdp_ipv4_udp_packets,xdp_redirect_attempts,xdp_passed_packets,af_xdp_rx_dropped,af_xdp_rx_invalid_descs,af_xdp_rx_ring_full,af_xdp_rx_fill_ring_empty_descs
```

Do not aggregate away individual runs. After CSV output, print a concise comparison failure to stderr and exit `5` if any run has a checksum mismatch, a sequence gap, unexpected invalid payload, sender count mismatch, or an AF_XDP redirect relationship failure. A successful benchmark exits `0` and prints the output file/temp trace location only when explicitly requested by `--keep-artifacts`; otherwise temporary files are removed.

The benchmark report must be interpreted as copy-mode veth results. It may state that AF_XDP reduced or increased measured latency/throughput only for the exact kernel, topology, compiler, and run parameters recorded; it must not claim zero-copy or physical-NIC performance.

### 15. Verification sequence for individual milestone execution

Execute milestones in order, stopping after each acceptance check succeeds. Each step must leave the tree/build in a state usable by the next step; do not attempt a one-shot implementation.

1. **Build contract:** configure the empty project and prove dependency detection and BPF object compilation with `cmake -S . -B build -DCMAKE_BUILD_TYPE=Release && cmake --build build -j`.
2. **Protocol/trace:** run `build/shunt-tracegen --output /tmp/shunt.trace --count 10 --seed 1 --instruments 4`, then `build/shunt-replay --trace /tmp/shunt.trace --destination 127.0.0.1 --port 9000 --dry-run`; verify exact header/count output.
3. **Core:** run `ctest --test-dir build --output-on-failure`; it must print `core_selftest: PASS`.
4. **Baseline network path:** create namespaces, run UDP receiver and replay 10,000 events, and verify READY/RESULT, checksum, sequence counters, and no malformed payloads.
5. **Direct AF_XDP socket:** run AF_XDP receiver against the same trace and verify copy-mode READY, successful ring polling, and nonnegative AF_XDP statistics.
6. **XDP redirect:** verify the BPF map counters and AF_XDP packet count against the replay count. Send one non-feed UDP port packet and verify it increases `xdp_passed_packets` without appearing in feed state.
7. **Parity smoke:** run `scripts/build1-smoke.sh`; both receivers must produce equal checksums and equal valid update counts.
8. **Benchmark:** run `scripts/build1-benchmark.sh --count 100000 --seed 1 --instruments 1024 --runs 3 --rate-pps 0`, retain the CSV, and inspect every row for sender count, gap, checksum, XDP, and AF_XDP kernel statistics before making any performance claim.

Required smoke evidence is a real receiver READY line, a real replay summary, a real RESULT line from each mode, equal state checksums, and the AF_XDP/XDP counters. A compile or unit-test pass alone is insufficient.

### 16. Keep Build 1 boundaries explicit in the implementation

Build 1 uses one RX queue, IPv4/UDP/untagged Ethernet, a 40-byte single-buffer payload, generic XDP on veth, a single receiver thread, and forced AF_XDP copy mode. Packets outside those conditions are passed by XDP or counted invalid in user space according to the layer that rejects them. Do not add zero-copy flags, multi-queue scheduling, hardware timestamping, IPv6/VLAN parsing, order-book depth levels, feed recovery, persistence, or a production configuration system to this build; those would change the measurement target rather than complete the requested copy-mode product.

## Critical files & anchors

- `bpf/shunt_kern.bpf.c` — `shunt_xdp`; verifier-safe Ethernet/IPv4/UDP parser, three maps, generic-XDP redirect behavior.
- `include/shunt/protocol.hpp` — `WireUpdate`, `ParseResult`, `decode_wire`, `encode_wire`; shared wire contract for replay and both receivers.
- `src/af_xdp.cpp` — `AfXdpSocket`; direct `linux/if_xdp.h` UMEM, RX/fill ring mmap, copy-mode bind, poll, recycle, and kernel statistics.
- `src/processor.cpp` — `FeedProcessor::process`; the only shared packet-to-state path used by UDP and AF_XDP ingress.
- `scripts/build1-benchmark.sh` — same-trace, alternating-order benchmark orchestration and CSV/result validation.

## Verification

The implementation is complete only when all of the following are observed on the target machine:

- The Release CMake build succeeds with the generated BPF object and no libxdp dependency.
- `ctest --test-dir build --output-on-failure` succeeds and exercises parser rejection, sequence gaps, state checksum, trace validation, percentile calculation, and ring arithmetic.
- The namespace script creates only `shunt-tx`/`shunt-rx`, connects `10.77.0.1` to `10.77.0.2`, and can destroy them without touching the host Wi-Fi interface.
- A 10,000-record trace reaches both receivers; both report equal `state_checksum`, `valid_updates=10000`, `missing_sequences=0`, and `late_or_duplicate=0`.
- AF_XDP prints `mode=copy`, attaches `shunt_xdp` in `XDP_FLAGS_SKB_MODE`, polls the RX ring, recycles frames, and reports kernel statistics.
- The BPF counters show matching feed packets were eligible for redirect, while a packet sent to a different UDP port is passed and does not modify feed state.
- The three-run benchmark emits one CSV row per receiver per run, preserves the same logical trace, reports p50/p99 latency and throughput fields, and fails rather than hiding any parity or loss mismatch.
- Any observed packet loss, invalid descriptor, or checksum mismatch is surfaced in the result and stops the benchmark with exit code `5`; no script changes the expected count to make the run pass.

## Assumptions & contingencies

- The existing `AGENTS.md` scope is authoritative for this repository. No narrower repository instruction file or existing implementation was present in the inspected tree.
- The host remains x86-64 Linux with a kernel exposing AF_XDP and generic XDP on veth. If `socket(AF_XDP, ...)`, `XDP_UMEM_REG`, or generic XDP attachment is unavailable, stop with a setup error and record the kernel/interface prerequisite; do not replace Build 1 with a UDP-only result.
- libxdp remains unavailable. The direct UAPI implementation is therefore mandatory. If the installed kernel headers change the AF_XDP UAPI shape, adapt only the direct ring code to the installed header and preserve the fixed external behavior; do not add libxdp as a workaround.
- `iproute2` is required for namespace orchestration. If `ip` is missing, the scripts fail with exit code `3`; they do not attempt an alternate namespace library.
- Root is required for namespace creation and XDP loading. Builds, trace generation, core tests, and dry-run trace validation may run unprivileged.
- The benchmark's latency is user-space one-way latency based on shared host `CLOCK_MONOTONIC_RAW` timestamps, not exchange or NIC hardware latency. Any clock-domain anomaly is counted as `latency_invalid` and prevents a performance claim if non-zero.
- A veth can still drop packets under overload. The correct response is to report the sender count, receiver count, sequence gaps, and AF_XDP kernel counters; never silently equate received packets with sent packets.
- The requested architecture document is the plan artifact in this read-only planning stage. When implementation access is granted, preserve this specification in repository `architecture.md` before executing the individual code milestones.
