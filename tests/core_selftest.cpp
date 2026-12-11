// Core behavior checks (architecture.md §13). CHECK, not assert: Release builds define NDEBUG.
#include "shunt/shunt.hpp"

#include <array>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <vector>

using namespace shunt;

#define CHECK(cond)                                                              \
    do {                                                                         \
        if (!(cond)) {                                                           \
            std::fprintf(stderr, "%s:%d: CHECK failed: %s\n", __FILE__, __LINE__, #cond); \
            std::exit(1);                                                        \
        }                                                                        \
    } while (0)

namespace {

using Buf = std::array<std::byte, kWireSize>;

Buf encode(const WireUpdate& u) {
    Buf b{};
    encode_wire(u, b);
    return b;
}

WireUpdate sample() {
    return {.sequence = 0x0102030405060708ULL, .origin_ns = 0x1112131415161718ULL,
            .instrument_id = 7, .price_ticks = 123456, .quantity = 42, .side = kSideAsk};
}

ParseResult decode(std::span<const std::byte> b, std::uint32_t instruments = 32) {
    WireUpdate out{};
    return decode_wire(b, instruments, out);
}

void test_round_trip() {
    const WireUpdate in = sample();
    const Buf b = encode(in);
    CHECK(b[4] == std::byte{0x01} && b[11] == std::byte{0x08});  // big-endian sequence
    WireUpdate out{};
    CHECK(decode_wire(b, 32, out) == ParseResult::ok);
    CHECK(out.sequence == in.sequence && out.origin_ns == in.origin_ns);
    CHECK(out.instrument_id == in.instrument_id && out.price_ticks == in.price_ticks);
    CHECK(out.quantity == in.quantity && out.side == in.side);
}

void test_rejections() {
    const Buf good = encode(sample());
    CHECK(decode(std::span(good).first(39)) == ParseResult::wrong_size);
    std::array<std::byte, 41> longer{};
    CHECK(decode(longer) == ParseResult::wrong_size);
    CHECK(decode({}) == ParseResult::wrong_size);

    auto mutated = [&](std::size_t at, std::uint8_t v) { Buf b = good; b[at] = std::byte{v}; return b; };
    CHECK(decode(mutated(0, 0x00)) == ParseResult::bad_magic);
    CHECK(decode(mutated(1, 0x00)) == ParseResult::bad_magic);
    CHECK(decode(mutated(2, 2)) == ParseResult::bad_version);
    CHECK(decode(mutated(3, 9)) == ParseResult::bad_kind);
    CHECK(decode(mutated(39, 1)) == ParseResult::bad_reserved);
    CHECK(decode(mutated(36, 0)) == ParseResult::bad_side);
    CHECK(decode(mutated(36, 3)) == ParseResult::bad_side);

    CHECK(decode(good, 7) == ParseResult::bad_value);  // instrument 7 out of range for 7 instruments
    CHECK(decode(good, 8) == ParseResult::ok);
    WireUpdate u = sample();
    u.quantity = 0;
    CHECK(decode(encode(u)) == ParseResult::bad_value);
    u = sample();
    u.price_ticks = 0;
    CHECK(decode(encode(u)) == ParseResult::bad_value);
    u.price_ticks = -5;
    CHECK(decode(encode(u)) == ParseResult::bad_value);
}

void test_sequence() {
    SequenceTracker t;
    CHECK(t.observe(10) == SequenceDisposition::first);
    CHECK(t.observe(11) == SequenceDisposition::contiguous);
    CHECK(t.observe(14) == SequenceDisposition::gap);
    CHECK(t.observe(13) == SequenceDisposition::late_or_duplicate);
    CHECK(t.observe(14) == SequenceDisposition::late_or_duplicate);
    const SequenceStats& s = t.stats();
    CHECK(s.first_sequence == 10 && s.last_sequence == 14 && s.accepted == 3);
    CHECK(s.gap_events == 1 && s.missing_sequences == 2 && s.late_or_duplicate == 2);
}

void test_generator_determinism() {
    EventGenerator a(1, 32), b(1, 32), c(2, 32);
    bool differs = false;
    for (std::uint64_t i = 1; i <= 1000; ++i) {
        const WireUpdate x = a.next(), y = b.next(), z = c.next();
        CHECK(x.sequence == i && y.sequence == i);
        CHECK(x.instrument_id == y.instrument_id && x.price_ticks == y.price_ticks);
        CHECK(x.quantity == y.quantity && x.side == y.side);
        CHECK(x.instrument_id < 32 && x.price_ticks >= 100000 && x.price_ticks < 200000);
        CHECK(x.quantity >= 1 && x.quantity <= 1000 && (x.side == kSideBid || x.side == kSideAsk));
        CHECK(decode(encode(x)) == ParseResult::ok);
        differs |= x.instrument_id != z.instrument_id || x.price_ticks != z.price_ticks;
    }
    CHECK(differs);
}

void test_checksum_parity_and_gap() {
    constexpr std::uint32_t kInstruments = 32;
    constexpr std::size_t kCount = 1000;
    EventGenerator gen(1, kInstruments);
    std::vector<WireUpdate> events;
    for (std::size_t i = 0; i < kCount; ++i) events.push_back(gen.next());

    // Drop the latest event (not the final one, so a later packet exposes the gap)
    // whose instrument/side is never updated again; its value must survive to the checksum.
    std::size_t drop = kCount;
    for (std::size_t i = kCount - 1; i-- > 0 && drop == kCount;) {
        bool overwritten = false;
        for (std::size_t j = i + 1; j < kCount; ++j)
            overwritten |= events[j].instrument_id == events[i].instrument_id && events[j].side == events[i].side;
        if (!overwritten) drop = i;
    }
    CHECK(drop < kCount - 1);

    FeedProcessor full(kInstruments, kCount), same(kInstruments, kCount), lossy(kInstruments, kCount);
    for (std::size_t i = 0; i < kCount; ++i) {
        const Buf b = encode(events[i]);
        full.process(b, 1);
        same.process(b, 1);
        if (i != drop) lossy.process(b, 1);
    }
    CHECK(full.state_checksum() == same.state_checksum());
    CHECK(full.state_checksum() != lossy.state_checksum());
    CHECK(full.metrics().valid_updates == kCount && full.sequence_stats().missing_sequences == 0);
    CHECK(lossy.sequence_stats().missing_sequences == 1 && lossy.sequence_stats().gap_events == 1);

    // Duplicate packet: valid, but must not change state.
    const std::uint64_t before = full.state_checksum();
    WireUpdate dup = events[0];
    dup.price_ticks += 1;
    full.process(encode(dup), 1);
    CHECK(full.sequence_stats().late_or_duplicate == 1 && full.state_checksum() == before);
    CHECK(full.metrics().state_updates == kCount);

    // Garbage counts as invalid without touching state.
    full.process({}, 1);
    CHECK(full.metrics().invalid_payloads == 1 && full.metrics().packets_seen == kCount + 2);
}

void test_latency() {
    FeedProcessor p(4, 5);
    CHECK(p.latency_percentile(50) == -1);
    const std::uint64_t latencies[] = {50, 10, 40, 20, 30};
    std::uint64_t seq = 1;
    for (std::uint64_t lat : latencies) {
        WireUpdate u = sample();
        u.instrument_id = 0;
        u.sequence = seq++;
        u.origin_ns = 1000;
        p.process(encode(u), 1000 + lat);
    }
    CHECK(p.latency_percentile(50) == 30 && p.latency_percentile(99) == 40);

    // Beyond the reservation, zero origin, and clock inversion are all latency_invalid.
    WireUpdate u = sample();
    u.instrument_id = 0;
    u.sequence = seq++;
    u.origin_ns = 1000;
    p.process(encode(u), 2000);  // reservation (5) exhausted
    FeedProcessor q(4, 5);
    u.origin_ns = 0;
    q.process(encode(u), 2000);
    u.origin_ns = 3000;
    q.process(encode(u), 2000);
    CHECK(p.metrics().latency_invalid == 1 && p.metrics().latencies_ns.size() == 5);
    CHECK(q.metrics().latency_invalid == 2 && q.metrics().valid_updates == 2);
}

// Ethernet + IPv4 (ihl words) + UDP header + payload, with `pad` trailing bytes.
std::vector<std::byte> make_frame(const Buf& payload, unsigned ihl, std::size_t pad) {
    std::vector<std::byte> f(14 + ihl * 4 + 8 + payload.size() + pad, std::byte{0});
    f[12] = std::byte{0x08};  // EtherType IPv4
    f[14] = static_cast<std::byte>(0x40 | ihl);
    f[14 + 9] = std::byte{17};  // UDP
    const std::size_t udp = 14 + ihl * 4, udp_len = 8 + payload.size();
    f[udp + 4] = static_cast<std::byte>(udp_len >> 8);
    f[udp + 5] = static_cast<std::byte>(udp_len & 0xff);
    std::copy(payload.begin(), payload.end(), f.begin() + static_cast<std::ptrdiff_t>(udp + 8));
    return f;
}

void test_frame_parse() {
    const Buf payload = encode(sample());
    for (unsigned ihl : {5u, 6u}) {  // with and without IP options
        const auto f = make_frame(payload, ihl, 6);  // trailing padding must be ignored
        const auto p = udp_payload_of_frame(f);
        CHECK(p.size() == kWireSize && std::equal(p.begin(), p.end(), payload.begin()));
        CHECK(decode(p) == ParseResult::ok);
    }
    const auto good = make_frame(payload, 5, 0);
    CHECK(udp_payload_of_frame(std::span(good).first(good.size() - 1)).empty());  // UDP len > frame
    CHECK(udp_payload_of_frame(std::span(good).first(41)).empty());               // truncated headers
    auto bad = good;
    bad[12] = std::byte{0x86};  // IPv6 EtherType
    CHECK(udp_payload_of_frame(bad).empty());
    bad = good;
    bad[14 + 9] = std::byte{6};  // TCP
    CHECK(udp_payload_of_frame(bad).empty());
    bad = good;
    bad[14] = std::byte{0x44};  // ihl 4 < 5
    CHECK(udp_payload_of_frame(bad).empty());
    bad = good;
    bad[14 + 20 + 5] = std::byte{7};  // UDP len 7 < header
    CHECK(udp_payload_of_frame(bad).empty());
}

void test_ring_math() {
    constexpr std::uint32_t kSize = 8;
    CHECK(ring_used(5, 5) == 0 && ring_free(5, 5, kSize) == kSize);
    CHECK(ring_used(6, 5) == 1 && ring_free(6, 5, kSize) == kSize - 1);
    CHECK(ring_used(13, 5) == kSize && ring_free(13, 5, kSize) == 0);
    CHECK(ring_used(2, UINT32_MAX - 1) == 4 && ring_free(2, UINT32_MAX - 1, kSize) == 4);
    CHECK(ring_slot(UINT32_MAX, kSize) == 7 && ring_slot(UINT32_MAX + 1u, kSize) == 0);
    CHECK(ring_slot(9, kSize) == 1);
}

}  // namespace

int main() {
    test_round_trip();
    test_rejections();
    test_sequence();
    test_generator_determinism();
    test_checksum_parity_and_gap();
    test_latency();
    test_frame_parse();
    test_ring_math();
    std::puts("core_selftest: PASS");
    return 0;
}
