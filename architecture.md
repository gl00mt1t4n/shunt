# shunt Build 1 — architecture and execution plan

## Context

Build 1 is a complete, measured market-data receiver using AF_XDP in forced copy mode, with native XDP attached to a veth pair between two Linux network namespaces. The receiver parses a deterministic UDP feed, detects sequence gaps, updates in-memory market state, and reports loss, throughput, and p50/p99 latency against a plain UDP-socket receiver processing identical replayed traffic. Build 1 never claims zero-copy or physical-NIC performance.

The repository contains only `AGENTS.md`. Machine facts: libbpf 1.7.0, clang, bpftool, gcc, CMake, and `<linux/if_xdp.h>` are installed; libxdp, `bpf/xsk.h`, and `xdp/xsk.h` are absent; XDP setup needs root. Therefore AF_XDP rings are implemented directly against the kernel UAPI, and libbpf is used only to load the BPF object, attach XDP, and access maps.

This file is the execution spec; on first implementation access, copy it verbatim to repository `architecture.md`. Milestones are executed one at a time (section 13), not in one shot.

## Approach

### 1. Repository layout and build

```text
CMakeLists.txt
architecture.md
bpf/shunt_kern.bpf.c
include/shunt/bpf_abi.h
include/shunt/shunt.hpp
src/core.cpp
include/shunt/af_xdp.hpp
src/af_xdp.cpp
src/recv_main.cpp
src/replay_main.cpp
tests/core_selftest.cpp
scripts/netns.sh
scripts/build1-smoke.sh
scripts/build1-benchmark.sh
```

- C++20 for user space, C for BPF. Flags: `-Wall -Wextra -Wpedantic -Wconversion -Wshadow`; Release `-O2`.
- `CMakeLists.txt` uses `find_package(PkgConfig REQUIRED)` and `pkg_check_modules(LIBBPF REQUIRED libbpf)`, plus `libelf` and `zlib` the same way. Use `check_include_file(linux/if_xdp.h ...)` and fail configuration if absent. No separate `cmake/` module.
- BPF object: `add_custom_command` running `clang -target bpf -O2 -g -c bpf/shunt_kern.bpf.c -I include -o ${CMAKE_BINARY_DIR}/bpf/shunt_kern.bpf.o`; wrap in a custom target `shunt_kern` that `ALL` builds.
- Targets:
  - `shunt_core` static library: `src/core.cpp`.
  - `shunt-recv`: `src/recv_main.cpp`, `src/af_xdp.cpp`, linked to `shunt_core`, libbpf, libelf, zlib.
  - `shunt-replay`: `src/replay_main.cpp`, linked to `shunt_core`.
  - `shunt-core-selftest`: `tests/core_selftest.cpp`, linked to `shunt_core`, registered with `add_test`.
- Do not use libxdp or add any dependency. The BPF object path is always passed explicitly via `--bpf-object`.

### 2. Wire protocol

Encode/decode every integer explicitly in big-endian. No packed structs or unaligned casts. The UDP payload is exactly 40 bytes:

| Offset | Size | Field | Encoding |
|---:|---:|---|---|
| 0 | 2 | magic | bytes `0x53 0x48` (`SH`) |
| 2 | 1 | version | `1` |
| 3 | 1 | kind | `1` = quote update |
| 4 | 8 | sequence | u64, starts at `1` |
| 12 | 8 | origin_ns | u64 `CLOCK_MONOTONIC_RAW` ns, written by replayer per packet |
| 20 | 4 | instrument_id | u32, `< instruments` |
| 24 | 8 | price_ticks | i64, `> 0` |
| 32 | 4 | quantity | u32, `> 0` |
| 36 | 1 | side | `1` bid, `2` ask |
| 37 | 3 | reserved | zero |

In `include/shunt/shunt.hpp`:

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
    ok, wrong_size, bad_magic, bad_version, bad_kind,
    bad_reserved, bad_side, bad_value,
};

ParseResult decode_wire(std::span<const std::byte> payload,
                        std::uint32_t instrument_count,
                        WireUpdate& out) noexcept;
void encode_wire(const WireUpdate& update,
                 std::span<std::byte, 40> out) noexcept;
```

`decode_wire` requires exactly 40 bytes and returns `bad_value` for instrument out of range, non-positive price, or zero quantity. It never throws.

### 3. Deterministic event generator (replaces a trace file)

No trace file format. Both replay and tests generate the same logical stream from `(seed, instruments)`:

```cpp
class EventGenerator {
public:
    EventGenerator(std::uint64_t seed, std::uint32_t instruments);
    WireUpdate next() noexcept;  // origin_ns left 0
};
```

Implementation: `std::mt19937_64 rng(seed)`; sequence starts at 1 and increments. Per event, draw four values in this exact order: `instrument_id = rng() % instruments`, `price_ticks = 100000 + int64(rng() % 100000)`, `quantity = 1 + uint32(rng() % 1000)`, `side = 1 + uint8(rng() & 1)`. `mt19937_64` output is specified by the C++ standard, so identical `(seed, instruments, count)` always yields identical traffic.

### 4. Core processor

All in `shunt.hpp` / `core.cpp`. UDP and AF_XDP ingress share this path. Neither duplicates parsing, sequence, state, or metric logic.

**Sequence tracker**

```cpp
enum class SequenceDisposition : std::uint8_t { first, contiguous, gap, late_or_duplicate };

struct SequenceStats {
    std::uint64_t first_sequence = 0, last_sequence = 0, accepted = 0;
    std::uint64_t gap_events = 0, missing_sequences = 0, late_or_duplicate = 0;
};

class SequenceTracker {
public:
    SequenceDisposition observe(std::uint64_t sequence) noexcept;
    const SequenceStats& stats() const noexcept;
};
```

Rules: the first observation is accepted. `seq == last + 1` is contiguous. `seq > last + 1` is accepted, increments `gap_events`, and adds `seq - last - 1` to `missing_sequences`. `seq <= last` increments `late_or_duplicate` and is not applied to state. Sequences never approach `UINT64_MAX` in Build 1, so no overflow handling is added.

**Market state**

```cpp
struct QuoteState {
    std::int64_t bid_price_ticks = 0; std::uint32_t bid_quantity = 0;
    std::int64_t ask_price_ticks = 0; std::uint32_t ask_quantity = 0;
};

class MarketState {
public:
    explicit MarketState(std::uint32_t instrument_count);
    void apply(const WireUpdate& u) noexcept;
    std::uint64_t checksum() const noexcept;
};
```

The vector is allocated once and owned by one thread, with no locks or atomics. `checksum()` is 64-bit FNV-1a over (instrument id, bid price, bid qty, ask price, ask qty) in ascending instrument order, as little-endian bytes. It is a parity oracle only.

**Metrics and processor**

```cpp
struct Metrics {
    std::uint64_t packets_seen = 0, bytes_seen = 0, valid_updates = 0;
    std::uint64_t invalid_payloads = 0, latency_invalid = 0, state_updates = 0;
    std::uint64_t first_receive_ns = 0, last_receive_ns = 0;
    std::vector<std::uint64_t> latencies_ns;  // reserved to expected_count
};

class FeedProcessor {
public:
    FeedProcessor(std::uint32_t instrument_count, std::uint64_t expected_count);
    void process(std::span<const std::byte> payload, std::uint64_t receive_ns) noexcept;
    const Metrics& metrics() const noexcept;
    const SequenceStats& sequence_stats() const noexcept;
    std::uint64_t state_checksum() const noexcept;
    std::int64_t latency_percentile(unsigned pct);  // sorts in place; -1 if empty
};
```

- `expected_count` must be `> 0`; the constructor reserves exactly that many latency slots. If more valid updates arrive than reserved, drop the sample and increment `latency_invalid`, so the hot loop never reallocates.
- `process`: increment packets/bytes, decode (on failure increment `invalid_payloads`), observe the sequence, then record latency `receive_ns - origin_ns` if `origin_ns != 0 && receive_ns >= origin_ns`, else increment `latency_invalid`. On `first`/`contiguous`/`gap`, apply to state and increment `state_updates`. Late/duplicate updates count as valid and get a latency sample, but are not applied to state.
- Percentile: nearest-rank index `(n - 1) * pct / 100` on the sorted samples.
- No allocation, logging, or throwing after construction.

**Ring index arithmetic (always tested)**

Put the AF_XDP ring index helpers in `shunt.hpp` so the selftest exercises them:

```cpp
constexpr std::uint32_t ring_used(std::uint32_t prod, std::uint32_t cons) noexcept { return prod - cons; }
constexpr std::uint32_t ring_free(std::uint32_t prod, std::uint32_t cons, std::uint32_t size) noexcept { return size - (prod - cons); }
constexpr std::uint32_t ring_slot(std::uint32_t idx, std::uint32_t size) noexcept { return idx & (size - 1); }
```

`af_xdp.cpp` must use only these helpers for index math.

### 5. Replay sender (`shunt-replay`)

```text
shunt-replay --destination IPv4 --port PORT --count N --seed S --instruments N
             --rate-pps N [--dry-run]
```

- All options are required except `--dry-run`. `--rate-pps 0` means unpaced (throughput mode). Reject zero count or instruments.
- Unconnected UDP socket, explicit destination, `sendmmsg` in batches of 32. Linux always provides `sendmmsg`, so there is no fallback path.
- Build each batch from `EventGenerator`. Stamp `origin_ns` **per packet** with `CLOCK_MONOTONIC_RAW` as each payload is encoded, immediately before the batch's `sendmmsg`. Packets in a batch therefore carry stamps up to one batch-encode apart. This skew is bounded by the encode time of 32 payloads and must be noted in results.
- Pacing for a non-zero rate: compute the absolute deadline `start + sent * 1e9 / rate` (computed as `(sent / rate) * 1e9 + (sent % rate) * 1e9 / rate` to avoid overflow) and wait with `clock_nanosleep(CLOCK_MONOTONIC, TIMER_ABSTIME)`. Never use relative sleeps. Pacing and `elapsed_ns` use `CLOCK_MONOTONIC` because `clock_nanosleep` doesn't accept `CLOCK_MONOTONIC_RAW`; only `origin_ns` stamps use `CLOCK_MONOTONIC_RAW`.
- Retry `EINTR`. If `sendmmsg` sends fewer than the batch, resend the remainder. Treat `ENOBUFS`/`EAGAIN` as a retry after resending the remainder, and treat any other errno as a runtime error (exit 4, print the sent count).
- `--dry-run` sends nothing and prints the first 3 generated events as `EVENT seq=... inst=... price=... qty=... side=...` (determinism check).
- On success, print exactly one line:

```text
REPLAY sent=... elapsed_ns=... send_pps=... rate_pps=... seed=... instruments=...
```

### 6. UDP baseline receiver (`shunt-recv --mode udp`)

```text
shunt-recv --mode udp --bind IPv4 --port PORT --instruments N --expected-count N
           --idle-timeout-ms N --max-runtime-ms N
```

- `socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0)`. Request a 4 MiB receive buffer with `SO_RCVBUFFORCE` (root bypasses `net.core.rmem_max`), falling back to `SO_RCVBUF`. Print the effective value from `getsockopt` in the RESULT line (`udp_rcvbuf=`; the kernel reports double the request, e.g. `8388608`), so nobody is misled by a tiny default buffer.
- Plain `recvfrom` into one preallocated 2048-byte buffer. No `recvmmsg`: the baseline is the ordinary per-datagram path.
- Wait with `poll` for readiness, then drain with `recvfrom(..., MSG_DONTWAIT)` until `EAGAIN`, so it's still one syscall per datagram but without a `poll` per datagram. Timestamp with `CLOCK_MONOTONIC_RAW` immediately after each `recvfrom` returns, then call `FeedProcessor::process`.
- Until M6, `--mode` accepts only `udp`; `af_xdp` is a CLI error (exit 2).
- Print `READY receiver=udp bind=... port=...` and flush after a successful bind.
- Stop: SIGINT/SIGTERM sets a `volatile sig_atomic_t`. After the first packet, a poll timeout of `--idle-timeout-ms` ends the run. `--max-runtime-ms` from READY is a hard cap. Both timeouts are normal completion (exit 0).

### 7. Direct AF_XDP ring engine (`src/af_xdp.cpp`)

`class AfXdpSocket` covers the lifecycle below and is used only by af_xdp mode:

1. Validate frame size, frame count, and power-of-two ring sizes.
2. UMEM: `mmap(MAP_PRIVATE|MAP_ANONYMOUS)` of `frame_count * frame_size` bytes, with defaults `frame_count=4096` and `frame_size=2048`. Register with `XDP_UMEM_REG` (`headroom=0`, `flags=0`).
3. `socket(AF_XDP, SOCK_RAW | SOCK_CLOEXEC, 0)`.
4. Rings via `setsockopt(SOL_XDP, ...)`: `XDP_RX_RING=2048`, `XDP_UMEM_FILL_RING=4096`, and `XDP_UMEM_COMPLETION_RING=64`. The completion ring is always created even though Build 1 never transmits, because bind requires a UMEM with both fill and completion rings. Never create a TX ring.
5. `getsockopt(XDP_MMAP_OFFSETS)`, then mmap RX at `XDP_PGOFF_RX_RING`, fill at `XDP_UMEM_PGOFF_FILL_RING`, and completion at `XDP_UMEM_PGOFF_COMPLETION_RING`. Read the producer with `__atomic_load_n(..., __ATOMIC_ACQUIRE)` and publish the consumer/producer with `__atomic_store_n(..., __ATOMIC_RELEASE)`.
6. Before bind, post all 4096 frame addresses (`i * frame_size`) to the fill ring.
7. Bind `sockaddr_xdp{ AF_XDP, XDP_COPY | XDP_USE_NEED_WAKEUP, ifindex, queue_id=0, 0 }`. `XDP_COPY` is mandatory; never try `XDP_ZEROCOPY`.
8. RX loop: take up to 64 descriptors. For each, if `desc.options & XDP_PKT_CONTD` count `afxdp_multibuf_drops`; otherwise timestamp (`CLOCK_MONOTONIC_RAW`) and pass the UDP payload to `FeedProcessor::process`. The payload sits at `umem + addr + 14 + ihl*4 + 8`; parse the Ethernet/IPv4/UDP header lengths with bounds checks against `desc.len`, and on a malformed header count `invalid_payloads` via `process` with an empty span. Release the RX consumer, write every address back to the fill ring, publish the fill producer, and if the fill ring flags have `XDP_RING_NEED_WAKEUP`, call `recvfrom(fd, nullptr, 0, MSG_DONTWAIT, nullptr, nullptr)`.
9. When RX is empty, `poll(fd, POLLIN, timeout)` (retry `EINTR`). This feeds the same idle/max-runtime stop policy as UDP. No busy-spinning.
10. At shutdown, `getsockopt(XDP_STATISTICS)` exposes `rx_dropped`, `rx_invalid_descs`, `rx_ring_full`, and `rx_fill_ring_empty_descs`.
11. The destructor unmaps rings, closes the fd, and unmaps UMEM. It must be safe after partial setup.

### 8. XDP program and BPF ABI

`include/shunt/bpf_abi.h` (C, included by BPF and C++):

```c
#define SHUNT_XSK_MAX_QUEUES 64
struct shunt_bpf_config { __u16 udp_dst_port; __u16 reserved; };  /* port in network order */
struct shunt_bpf_stats  { __u64 packets_seen; __u64 feed_packets; __u64 redirect_attempts; __u64 passed_packets; };
```

`bpf/shunt_kern.bpf.c`:

- Maps: `xsks_map` (`BPF_MAP_TYPE_XSKMAP`, `max_entries=SHUNT_XSK_MAX_QUEUES`), `config_map` (`ARRAY`, 1 entry), and `stats_map` (`PERCPU_ARRAY`, 1 entry).
- `SEC("xdp") int shunt_xdp(struct xdp_md *ctx)`:
  1. Increment `packets_seen`. Bounds-check `ethhdr`; anything other than `h_proto == htons(ETH_P_IP)` gets `passed_packets++` and `XDP_PASS` (no VLAN parsing).
  2. Bounds-check `iphdr`, require `version == 4 && ihl >= 5`, and bounds-check `ihl*4`.
  3. Require `protocol == IPPROTO_UDP`, bounds-check `udphdr`, and compare `dest` to `config_map[0].udp_dst_port`. If it doesn't match: `passed_packets++`, `XDP_PASS`.
  4. On a match: `feed_packets++`, `redirect_attempts++`, then `return bpf_redirect_map(&xsks_map, ctx->rx_queue_index, XDP_PASS)`.
- No payload parsing, no `bpf_printk`, and `char LICENSE[] SEC("license") = "GPL";`.

### 9. AF_XDP receiver mode and BPF wiring

```text
shunt-recv --mode af_xdp --interface IFACE --port PORT --bpf-object PATH
           --instruments N --expected-count N --idle-timeout-ms N --max-runtime-ms N
```

The queue is always 0 (single-queue veth), so there is no queue option. Setup order:

1. `if_nametoindex`. On failure: setup error.
2. Construct `AfXdpSocket` (section 7, all steps through bind).
3. `bpf_object__open_file`, then `bpf_object__load`. Look up `shunt_xdp`, `xsks_map`, `config_map`, and `stats_map` by exact name; a missing name is a setup error.
4. Write `config_map[0] = { htons(port), 0 }`.
5. Attach with `bpf_xdp_attach(ifindex, prog_fd, XDP_FLAGS_DRV_MODE | XDP_FLAGS_UPDATE_IF_NOEXIST, nullptr)`. This is **native** XDP on veth. If it fails, it's a setup error that prints `native XDP attach failed on IFACE`. Never fall back to SKB mode.
6. `bpf_map_update_elem(xsks_map, &queue0, &xsk_fd, BPF_ANY)`.
7. Print `READY receiver=af_xdp interface=... ifindex=... queue=0 xdp=native afxdp=copy` and flush, then enter the RX loop.

Shutdown: sum `stats_map` across `libbpf_num_possible_cpus()`, then `bpf_xdp_detach(ifindex, XDP_FLAGS_DRV_MODE, nullptr)`, close the object, and destroy the socket. Every setup failure unwinds the completed steps in reverse order. No bpffs pinning.

Steps 3–5 and the shutdown detach live in `class XdpProgram` (`include/shunt/af_xdp.hpp`, `src/af_xdp.cpp`). Its constructor throws `std::runtime_error` after closing the object on any failure, and its destructor detaches. `shunt_core` stays free of libbpf; only `shunt-recv` links libbpf/libelf/zlib. Native attach is confirmed by `ip -n shunt-rx link show shunt-rx0` showing `xdp` (generic would show `xdpgeneric`).

### 10. CLI, exit codes, output

- One small parser function per binary in its `main` file: walk `argv` in `--key value` pairs, parse integers with `std::from_chars`, IPv4 with `inet_pton`. Reject unknown options, missing values, malformed numbers, and port 0. Exit `2` with usage on stderr.
- Exit codes: `0` completed run, `2` CLI error, `3` setup error, `4` runtime error, `5` verification mismatch (scripts only).
- Receiver result: one stdout line after shutdown:

```text
RESULT receiver=... packets_seen=... bytes_seen=... valid_updates=... invalid_payloads=... latency_invalid=... late_or_duplicate=... state_updates=... gap_events=... missing_sequences=... first_sequence=... last_sequence=... active_window_ns=... p50_latency_ns=... p99_latency_ns=... state_checksum=... udp_rcvbuf=... xdp_packets_seen=... xdp_feed_packets=... xdp_redirect_attempts=... xdp_passed_packets=... afxdp_rx_dropped=... afxdp_rx_invalid_descs=... afxdp_rx_ring_full=... afxdp_rx_fill_ring_empty_descs=... afxdp_multibuf_drops=...
```

Fields that don't apply to a mode print `-`. `active_window_ns = last_receive_ns - first_receive_ns`. Errors go to stderr.

### 11. Namespace topology (`scripts/netns.sh`)

Subcommands: `create`, `status`, `destroy`. Require root and `ip`; otherwise exit `3` with the missing prerequisite.

```text
namespaces: shunt-tx, shunt-rx
veths:      shunt-tx0 (in shunt-tx) <-> shunt-rx0 (in shunt-rx)
addresses:  10.77.0.1/24 on shunt-tx0, 10.77.0.2/24 on shunt-rx0
feed port:  9000
```

- `create` fails if either namespace exists. It creates the namespaces, `ip link add shunt-tx0 netns shunt-tx type veth peer name shunt-rx0 netns shunt-rx`, assigns addresses, brings up both links and `lo`, and verifies with `ip netns exec shunt-tx ping -c1 -W1 10.77.0.2`.
- **Native XDP on veth requires the peer to accept redirected/XDP frames:** after setup, run `ip netns exec shunt-rx ethtool -L shunt-rx0 rx 1 tx 1 2>/dev/null || true` (no-op if already single-queue). Also enable GRO on the peer: `ip netns exec shunt-tx ethtool -K shunt-tx0 gro on`, so the veth native-XDP receive path is active.
- `destroy` deletes only `shunt-tx` and `shunt-rx` and tolerates absence. It never touches the physical Wi-Fi interface.

### 12. CPU pinning and measurement policy

All smoke and benchmark runs pin processes with `taskset`:

- receiver: CPU 2
- replayer: CPU 4
- If the machine has fewer than 6 online CPUs (`nproc`), use CPUs `1` and `nproc-1`; the script prints the CPUs used.

The pinned CPU numbers are recorded in the benchmark output header line `# cpus receiver=... replay=...`. CPU frequency governor and SMT are not changed. The script records `cat /sys/devices/system/cpu/cpu*/cpufreq/scaling_governor | sort -u` into the header so results state the conditions.

### 13. Self-test (`tests/core_selftest.cpp`)

One executable that prints `core_selftest: PASS`. It uses its own `CHECK` macro, not `assert`, because Release builds define `NDEBUG` and would compile `assert` out.

1. Encode/decode round-trip of all fields.
2. Each `ParseResult` rejection: wrong size, magic, version, kind, reserved, side, instrument out of range, zero quantity, non-positive price.
3. Sequence `10, 11, 14, 13, 14` gives first, contiguous, gap, late, late; `gap_events=1`, `missing_sequences=2`, `late_or_duplicate=2`.
4. Two runs of `EventGenerator(1, 32)` produce identical first 1000 events; seed 2 differs.
5. Feeding the same generated stream into two `FeedProcessor`s gives equal checksums. Dropping one event gives `missing_sequences=1` and changes the checksum. The test drops the latest non-final event whose instrument/side is never updated later, so a random overwrite can't hide the change. A duplicate packet doesn't change state, and an empty payload counts as invalid.
6. Percentiles on `{50, 10, 40, 20, 30}`: p50 = 30, p99 = 40 (nearest-rank index `(n-1)*pct/100`). Empty gives -1.
7. Ring helpers: empty (`prod == cons`), one item, full (`used == size`), and wraparound with `prod = 2`, `cons = UINT32_MAX - 1` giving `used == 4`.

### 14. Smoke script (`scripts/build1-smoke.sh`)

Root-required, bounded integration. It calls only the binaries and `netns.sh`.

1. Check root, `build/shunt-recv`, `build/shunt-replay`, and `build/bpf/shunt_kern.bpf.o`. Run `netns.sh create` with an EXIT trap running `netns.sh destroy` and killing the receiver. Logs go to `${TMPDIR:-/tmp}/shunt-smoke.$$`, which is removed on exit.
2. For each mode in `udp`, `af_xdp`: start the pinned receiver in `shunt-rx` (`--port 9000 --instruments 32 --expected-count 10000 --idle-timeout-ms 1000 --max-runtime-ms 30000`), wait up to 5 s for `READY`, run the pinned replay from `shunt-tx` (`--count 10000 --seed 1 --instruments 32 --rate-pps 50000`), and wait for `RESULT`.
3. Pass criteria (exit `5` otherwise): both modes report `valid_updates=10000`, `missing_sequences=0`, `invalid_payloads=0`, and equal `state_checksum`. AF_XDP READY contains `xdp=native afxdp=copy`, and `xdp_feed_packets == xdp_redirect_attempts == packets_seen`.
4. Pass-through check: after the af_xdp replay finishes and before idle timeout, send one UDP datagram to port 9001 from `shunt-tx` (bash `/dev/udp/10.77.0.2/9001` inside `ip netns exec`). Expected: `xdp_passed_packets >= 1` and `packets_seen` still 10000.

At 50k pps loss is not expected on veth, so loss in the smoke test is a real failure. The benchmark (section 15) treats loss as data, not failure.

### 15. Benchmark (`scripts/build1-benchmark.sh`)

```text
--count N (default 200000)  --seed S (default 1)  --instruments N (default 1024)
--runs N (default 5)  --rates LIST (default 50000,100000,200000,400000,0)
```

- Rate `0` is unpaced throughput mode. Its latency columns are recorded but labeled queue-dominated in the summary, and only the throughput/loss columns are interpreted.
- Topology is created once per script invocation; the trap destroys it.
- For each rate, for each run: run both modes with identical `--count/--seed/--instruments/--rate-pps`. Mode order alternates by run index (odd: udp first; even: af_xdp first). Receivers and replayer are pinned per section 12.
- Output CSV to stdout. Header comment lines: `# kernel=$(uname -r)`, `# cpus receiver=... replay=...`, `# governor=...`, `# afxdp=copy xdp=native topology=veth`, `# replay_timestamp_skew=per-packet stamp, batch of 32`. Then:

```text
rate_pps,run,receiver,sent,send_pps,packets_seen,valid_updates,invalid_payloads,late_or_duplicate,gap_events,missing_sequences,loss_pct,active_window_ns,recv_pps,p50_latency_ns,p99_latency_ns,latency_invalid,state_checksum,udp_rcvbuf,xdp_feed_packets,xdp_redirect_attempts,xdp_passed_packets,afxdp_rx_dropped,afxdp_rx_invalid_descs,afxdp_rx_ring_full,afxdp_rx_fill_ring_empty_descs,afxdp_multibuf_drops
```

`loss_pct = 100 * (sent - valid_updates) / sent` and `recv_pps = valid_updates * 1e9 / active_window_ns`; both are computed in the script with `awk`.
- **Loss is a measured result, not a failure.** Exit `5` only for correctness violations:
  - `invalid_payloads > 0` or `afxdp_rx_invalid_descs > 0`;
  - `late_or_duplicate > 0` (veth must not reorder);
  - for a given rate/run, both modes have `missing_sequences == 0` but `state_checksum` differs;
  - af_xdp mode with `xdp_redirect_attempts != xdp_feed_packets`;
  - a missing READY/REPLAY/RESULT line, or a non-zero exit from any binary.
- After the CSV, print a stderr summary per rate and receiver: median of p50, median of p99, and mean loss_pct across runs (computed with `sort`/`awk`). No claim beyond these numbers. Results describe copy-mode AF_XDP with native XDP on veth on this kernel only.

### 16. Build 1 boundaries

One RX queue, untagged Ethernet/IPv4/UDP, single-buffer 40-byte payloads, native XDP on veth, one receiver thread, AF_XDP `XDP_COPY`. Zero-copy, multi-queue, hardware timestamps, IPv6/VLAN, book depth, gap recovery, and persistence belong to later work. The only Build 2 hook is that `AfXdpSocket` takes bind flags as a constructor argument, fixed to `XDP_COPY | XDP_USE_NEED_WAKEUP` in Build 1.

## Milestones (execute one at a time)

Each milestone ends at its acceptance check. Don't start the next until it passes.

| # | Milestone | Sections | Acceptance |
|---|---|---|---|
| M0 ✅ | Copy this plan to `architecture.md`; CMake skeleton (dependency checks + BPF target) + pass-all XDP program compiles. User-space targets are added in the milestone that creates their sources. | 1 | `cmake -S . -B build -DCMAKE_BUILD_TYPE=Release && cmake --build build -j` produces `build/bpf/shunt_kern.bpf.o` |
| M1 ✅ | Protocol, generator, sequence, state, metrics, ring helpers + selftest | 2, 3, 4, 13 | `ctest --test-dir build --output-on-failure` prints `core_selftest: PASS` |
| M2 ✅ | Replayer | 5, 10 | `build/shunt-replay --destination 127.0.0.1 --port 9000 --count 3 --seed 1 --instruments 32 --rate-pps 0 --dry-run` prints 3 identical `EVENT` lines on two invocations |
| M3 ✅ | Namespaces | 11 | `sudo scripts/netns.sh create && sudo scripts/netns.sh status && sudo scripts/netns.sh destroy` succeeds; ping passes |
| M4 ✅ | UDP baseline receiver | 6, 10 | Manual run in namespaces: 10000 events at 50k pps give `valid_updates=10000 missing_sequences=0` |
| M5 ✅ | XDP program + loader, pass-through only (no XSK map entry yet) | 8, 9 | `shunt_xdp` attached native on `shunt-rx0`; UDP baseline still receives because redirect falls back to `XDP_PASS` with an empty XSK map |
| M6 | AF_XDP ring engine + receiver | 7, 9 | Manual af_xdp run: 10000 events give `valid_updates=10000`, READY shows `afxdp=copy`, and the UDP-socket receiver bound to the same port during the run receives nothing |
| M7 | Smoke | 12, 14 | `sudo scripts/build1-smoke.sh` exits 0 |
| M8 | Benchmark | 15 | `sudo scripts/build1-benchmark.sh` exits 0 and emits 2 × 5 × 5 = 50 data rows |

## Critical files & anchors

- `src/af_xdp.cpp` — `AfXdpSocket`: UMEM, fill/completion/RX rings, copy-mode bind, recycle, wakeup, stats.
- `bpf/shunt_kern.bpf.c` — `shunt_xdp`: verifier-safe header parse and redirect.
- `src/core.cpp` — `FeedProcessor::process`: the single shared packet → state path.
- `scripts/build1-benchmark.sh` — rate sweep, alternation, pinning, loss-as-data, correctness gates.

## Verification

- M1 selftest covers parser rejections, gap accounting, determinism, checksum parity, percentiles, and ring wraparound.
- Smoke (M7) proves end to end that both receivers see identical traffic, produce identical state, native XDP redirects every feed packet, and a non-feed packet is passed.
- Benchmark (M8) is the deliverable: a per-run CSV with loss, recv throughput, p50/p99 per rate for both receivers, plus the environment header. Performance statements cite only these rows.

## Assumptions & contingencies

- **Native XDP on veth:** if `bpf_xdp_attach` with `XDP_FLAGS_DRV_MODE` fails on `shunt-rx0`, first confirm the peer has GRO enabled or an XDP program attached (veth native XDP depends on peer configuration on some kernels). If it still fails, stop and report. Do not switch to SKB mode silently; changing to SKB mode requires a user decision and an update of the README claims.
- **Completion ring:** always created (section 7). If bind still fails with `EINVAL`, check ring sizes are powers of two and the UMEM length is page-aligned before anything else.
- **libxdp absent:** direct UAPI is mandatory; don't add libxdp.
- **Root** is required for M3+ only. Build, selftest, and dry-run are unprivileged.
- **Latency** is user-space one-way latency on a shared `CLOCK_MONOTONIC_RAW` clock, including replay stamp skew within a batch. It is not NIC or exchange latency.
- **`ethtool`** is used in `netns.sh`. If it's missing, the script prints a warning and continues, since the queue/GRO settings are best-effort, and the M5 attach check is the real gate.
