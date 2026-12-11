#pragma once

#include <cstddef>
#include <cstdint>
#include <random>
#include <span>
#include <vector>

namespace shunt {

// ---- Wire protocol (architecture.md §2): 40-byte big-endian UDP payload ----

inline constexpr std::size_t kWireSize = 40;
inline constexpr std::uint8_t kSideBid = 1;
inline constexpr std::uint8_t kSideAsk = 2;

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
                 std::span<std::byte, kWireSize> out) noexcept;

// UDP payload of an untagged Ethernet/IPv4/UDP frame (AF_XDP delivers whole frames).
// Length comes from the UDP header, so trailing Ethernet padding is ignored.
// Returns an empty span for anything malformed or non-IPv4/UDP.
std::span<const std::byte> udp_payload_of_frame(std::span<const std::byte> frame) noexcept;

// ---- Deterministic event stream (§3): same (seed, instruments) => same events ----

class EventGenerator {
public:
    EventGenerator(std::uint64_t seed, std::uint32_t instruments);
    WireUpdate next() noexcept;  // origin_ns left 0; replayer stamps it

private:
    std::mt19937_64 rng_;
    std::uint32_t instruments_;
    std::uint64_t next_sequence_ = 1;
};

// ---- Sequence tracking (§4) ----

enum class SequenceDisposition : std::uint8_t { first, contiguous, gap, late_or_duplicate };

struct SequenceStats {
    std::uint64_t first_sequence = 0, last_sequence = 0, accepted = 0;
    std::uint64_t gap_events = 0, missing_sequences = 0, late_or_duplicate = 0;
};

class SequenceTracker {
public:
    SequenceDisposition observe(std::uint64_t sequence) noexcept;
    const SequenceStats& stats() const noexcept { return stats_; }

private:
    SequenceStats stats_;
};

// ---- Market state (§4) ----

struct QuoteState {
    std::int64_t bid_price_ticks = 0;
    std::uint32_t bid_quantity = 0;
    std::int64_t ask_price_ticks = 0;
    std::uint32_t ask_quantity = 0;
};

class MarketState {
public:
    explicit MarketState(std::uint32_t instrument_count);
    void apply(const WireUpdate& u) noexcept;     // caller guarantees a decoded update
    std::uint64_t checksum() const noexcept;      // FNV-1a parity oracle, not integrity

private:
    std::vector<QuoteState> quotes_;
};

// ---- Metrics and the shared packet -> state path (§4) ----

struct Metrics {
    std::uint64_t packets_seen = 0, bytes_seen = 0, valid_updates = 0;
    std::uint64_t invalid_payloads = 0, latency_invalid = 0, state_updates = 0;
    std::uint64_t first_receive_ns = 0, last_receive_ns = 0;
    std::vector<std::uint64_t> latencies_ns;  // reserved to expected_count; never grows past it
};

class FeedProcessor {
public:
    // Throws std::invalid_argument if instrument_count or expected_count is 0.
    FeedProcessor(std::uint32_t instrument_count, std::uint64_t expected_count);
    void process(std::span<const std::byte> payload, std::uint64_t receive_ns) noexcept;
    const Metrics& metrics() const noexcept { return metrics_; }
    const SequenceStats& sequence_stats() const noexcept { return sequence_.stats(); }
    std::uint64_t state_checksum() const noexcept { return state_.checksum(); }
    std::int64_t latency_percentile(unsigned pct);  // nearest rank; sorts in place; -1 if empty

private:
    std::uint32_t instrument_count_;
    Metrics metrics_;
    SequenceTracker sequence_;
    MarketState state_;
};

// ---- AF_XDP ring index arithmetic (§7): free-running u32 indices, power-of-two size ----

constexpr std::uint32_t ring_used(std::uint32_t prod, std::uint32_t cons) noexcept { return prod - cons; }
constexpr std::uint32_t ring_free(std::uint32_t prod, std::uint32_t cons, std::uint32_t size) noexcept { return size - (prod - cons); }
constexpr std::uint32_t ring_slot(std::uint32_t idx, std::uint32_t size) noexcept { return idx & (size - 1); }

}  // namespace shunt
