#include "shunt/shunt.hpp"

#include <algorithm>
#include <stdexcept>

namespace shunt {
namespace {

constexpr std::byte kMagic0{0x53};  // 'S'
constexpr std::byte kMagic1{0x48};  // 'H'
constexpr std::uint8_t kVersion = 1;
constexpr std::uint8_t kKindQuote = 1;

std::uint64_t load_be(const std::byte* p, int n) noexcept {
    std::uint64_t v = 0;
    for (int i = 0; i < n; ++i) v = (v << 8) | std::to_integer<std::uint64_t>(p[i]);
    return v;
}

void store_be(std::byte* p, std::uint64_t v, int n) noexcept {
    for (int i = n - 1; i >= 0; --i, v >>= 8) p[i] = static_cast<std::byte>(v & 0xff);
}

constexpr std::uint64_t kFnvOffset = 0xcbf29ce484222325ULL;
constexpr std::uint64_t kFnvPrime = 0x100000001b3ULL;

void fnv_mix(std::uint64_t& h, std::uint64_t v, int bytes) noexcept {
    for (int i = 0; i < bytes; ++i, v >>= 8) {  // little-endian byte order
        h ^= v & 0xff;
        h *= kFnvPrime;
    }
}

}  // namespace

ParseResult decode_wire(std::span<const std::byte> payload,
                        std::uint32_t instrument_count,
                        WireUpdate& out) noexcept {
    if (payload.size() != kWireSize) return ParseResult::wrong_size;
    const std::byte* p = payload.data();
    if (p[0] != kMagic0 || p[1] != kMagic1) return ParseResult::bad_magic;
    if (std::to_integer<std::uint8_t>(p[2]) != kVersion) return ParseResult::bad_version;
    if (std::to_integer<std::uint8_t>(p[3]) != kKindQuote) return ParseResult::bad_kind;
    if (load_be(p + 37, 3) != 0) return ParseResult::bad_reserved;
    const auto side = std::to_integer<std::uint8_t>(p[36]);
    if (side != kSideBid && side != kSideAsk) return ParseResult::bad_side;

    const auto instrument = static_cast<std::uint32_t>(load_be(p + 20, 4));
    const auto price = static_cast<std::int64_t>(load_be(p + 24, 8));
    const auto quantity = static_cast<std::uint32_t>(load_be(p + 32, 4));
    if (instrument >= instrument_count || price <= 0 || quantity == 0) return ParseResult::bad_value;

    out.sequence = load_be(p + 4, 8);
    out.origin_ns = load_be(p + 12, 8);
    out.instrument_id = instrument;
    out.price_ticks = price;
    out.quantity = quantity;
    out.side = side;
    return ParseResult::ok;
}

void encode_wire(const WireUpdate& u, std::span<std::byte, kWireSize> out) noexcept {
    std::byte* p = out.data();
    p[0] = kMagic0;
    p[1] = kMagic1;
    p[2] = std::byte{kVersion};
    p[3] = std::byte{kKindQuote};
    store_be(p + 4, u.sequence, 8);
    store_be(p + 12, u.origin_ns, 8);
    store_be(p + 20, u.instrument_id, 4);
    store_be(p + 24, static_cast<std::uint64_t>(u.price_ticks), 8);
    store_be(p + 32, u.quantity, 4);
    p[36] = std::byte{u.side};
    store_be(p + 37, 0, 3);
}

std::span<const std::byte> udp_payload_of_frame(std::span<const std::byte> frame) noexcept {
    constexpr std::size_t kEthLen = 14, kMinIpLen = 20, kUdpLen = 8;
    constexpr std::uint8_t kProtoUdp = 17;
    if (frame.size() < kEthLen + kMinIpLen + kUdpLen) return {};
    const std::byte* p = frame.data();
    if (load_be(p + 12, 2) != 0x0800) return {};  // EtherType IPv4
    const auto version_ihl = std::to_integer<std::uint8_t>(p[kEthLen]);
    const std::size_t ip_len = (version_ihl & 0x0fu) * 4u;
    if ((version_ihl >> 4) != 4 || ip_len < kMinIpLen) return {};
    if (std::to_integer<std::uint8_t>(p[kEthLen + 9]) != kProtoUdp) return {};
    const std::size_t udp_off = kEthLen + ip_len;
    if (frame.size() < udp_off + kUdpLen) return {};
    const auto udp_len = static_cast<std::size_t>(load_be(p + udp_off + 4, 2));
    if (udp_len < kUdpLen || udp_off + udp_len > frame.size()) return {};
    return frame.subspan(udp_off + kUdpLen, udp_len - kUdpLen);
}

EventGenerator::EventGenerator(std::uint64_t seed, std::uint32_t instruments)
    : rng_(seed), instruments_(instruments) {
    if (instruments == 0) throw std::invalid_argument("instruments must be > 0");
}

WireUpdate EventGenerator::next() noexcept {
    // Draw order is part of the determinism contract (architecture.md §3).
    WireUpdate u{};
    u.sequence = next_sequence_++;
    u.instrument_id = static_cast<std::uint32_t>(rng_() % instruments_);
    u.price_ticks = 100000 + static_cast<std::int64_t>(rng_() % 100000);
    u.quantity = 1 + static_cast<std::uint32_t>(rng_() % 1000);
    u.side = static_cast<std::uint8_t>(1 + (rng_() & 1));
    return u;
}

SequenceDisposition SequenceTracker::observe(std::uint64_t seq) noexcept {
    if (stats_.accepted == 0) {
        stats_.first_sequence = stats_.last_sequence = seq;
        stats_.accepted = 1;
        return SequenceDisposition::first;
    }
    if (seq <= stats_.last_sequence) {
        ++stats_.late_or_duplicate;
        return SequenceDisposition::late_or_duplicate;
    }
    // Build 1 sequences never approach UINT64_MAX, so last + 1 cannot overflow.
    const auto disposition = seq == stats_.last_sequence + 1 ? SequenceDisposition::contiguous
                                                              : SequenceDisposition::gap;
    if (disposition == SequenceDisposition::gap) {
        ++stats_.gap_events;
        stats_.missing_sequences += seq - stats_.last_sequence - 1;
    }
    stats_.last_sequence = seq;
    ++stats_.accepted;
    return disposition;
}

MarketState::MarketState(std::uint32_t instrument_count) : quotes_(instrument_count) {}

void MarketState::apply(const WireUpdate& u) noexcept {
    QuoteState& q = quotes_[u.instrument_id];
    if (u.side == kSideBid) {
        q.bid_price_ticks = u.price_ticks;
        q.bid_quantity = u.quantity;
    } else {
        q.ask_price_ticks = u.price_ticks;
        q.ask_quantity = u.quantity;
    }
}

std::uint64_t MarketState::checksum() const noexcept {
    std::uint64_t h = kFnvOffset;
    for (std::size_t i = 0; i < quotes_.size(); ++i) {
        const QuoteState& q = quotes_[i];
        fnv_mix(h, i, 4);
        fnv_mix(h, static_cast<std::uint64_t>(q.bid_price_ticks), 8);
        fnv_mix(h, q.bid_quantity, 4);
        fnv_mix(h, static_cast<std::uint64_t>(q.ask_price_ticks), 8);
        fnv_mix(h, q.ask_quantity, 4);
    }
    return h;
}

FeedProcessor::FeedProcessor(std::uint32_t instrument_count, std::uint64_t expected_count)
    : instrument_count_(instrument_count), state_(instrument_count) {
    if (instrument_count == 0) throw std::invalid_argument("instrument_count must be > 0");
    if (expected_count == 0) throw std::invalid_argument("expected_count must be > 0");
    metrics_.latencies_ns.reserve(expected_count);
}

void FeedProcessor::process(std::span<const std::byte> payload, std::uint64_t receive_ns) noexcept {
    Metrics& m = metrics_;
    ++m.packets_seen;
    m.bytes_seen += payload.size();
    if (m.first_receive_ns == 0) m.first_receive_ns = receive_ns;
    m.last_receive_ns = receive_ns;

    WireUpdate u;
    if (decode_wire(payload, instrument_count_, u) != ParseResult::ok) {
        ++m.invalid_payloads;
        return;
    }
    ++m.valid_updates;

    // Never reallocate in the hot path: samples beyond the reservation count as invalid.
    if (u.origin_ns != 0 && receive_ns >= u.origin_ns &&
        m.latencies_ns.size() < m.latencies_ns.capacity()) {
        m.latencies_ns.push_back(receive_ns - u.origin_ns);
    } else {
        ++m.latency_invalid;
    }

    if (sequence_.observe(u.sequence) != SequenceDisposition::late_or_duplicate) {
        state_.apply(u);
        ++m.state_updates;
    }
}

std::int64_t FeedProcessor::latency_percentile(unsigned pct) {
    auto& s = metrics_.latencies_ns;
    if (s.empty()) return -1;
    std::sort(s.begin(), s.end());
    return static_cast<std::int64_t>(s[(s.size() - 1) * pct / 100]);
}

}  // namespace shunt
