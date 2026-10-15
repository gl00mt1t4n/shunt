// shunt-replay: deterministic UDP feed sender (architecture.md §5).
#include "shunt/shunt.hpp"

#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <cerrno>
#include <charconv>
#include <cstdio>
#include <cstring>
#include <ctime>
#include <string_view>

namespace {

constexpr int kExitCli = 2, kExitSetup = 3, kExitRuntime = 4;
constexpr std::size_t kBatch = 32;
constexpr std::uint64_t kNsPerSec = 1'000'000'000ULL;

struct Options {
    sockaddr_in destination{};
    std::uint64_t count = 0, seed = 0, rate_pps = 0;
    std::uint32_t instruments = 0;
    bool dry_run = false;
};

[[noreturn]] void usage(const char* why) {
    std::fprintf(stderr,
                 "shunt-replay: %s\n"
                 "usage: shunt-replay --destination IPv4 --port PORT --count N --seed S\n"
                 "                    --instruments N --rate-pps N [--dry-run]\n",
                 why);
    std::exit(kExitCli);
}

template <typename T>
T parse_uint(std::string_view key, std::string_view text) {
    T v{};
    const auto [end, ec] = std::from_chars(text.data(), text.data() + text.size(), v);
    if (ec != std::errc{} || end != text.data() + text.size()) {
        std::fprintf(stderr, "shunt-replay: bad value for %.*s: '%.*s'\n", static_cast<int>(key.size()),
                     key.data(), static_cast<int>(text.size()), text.data());
        usage("invalid number");
    }
    return v;
}

Options parse_args(int argc, char** argv) {
    Options o;
    o.destination.sin_family = AF_INET;
    unsigned seen = 0;  // bitmask of required options
    for (int i = 1; i < argc; ++i) {
        const std::string_view key = argv[i];
        if (key == "--dry-run") {
            o.dry_run = true;
            continue;
        }
        if (i + 1 >= argc) usage("missing value");
        const std::string_view val = argv[++i];
        if (key == "--destination") {
            if (inet_pton(AF_INET, argv[i], &o.destination.sin_addr) != 1) usage("bad --destination IPv4");
            seen |= 1;
        } else if (key == "--port") {
            const auto port = parse_uint<std::uint16_t>(key, val);
            if (port == 0) usage("--port must be 1-65535");
            o.destination.sin_port = htons(port);
            seen |= 2;
        } else if (key == "--count") {
            o.count = parse_uint<std::uint64_t>(key, val);
            seen |= 4;
        } else if (key == "--seed") {
            o.seed = parse_uint<std::uint64_t>(key, val);
            seen |= 8;
        } else if (key == "--instruments") {
            o.instruments = parse_uint<std::uint32_t>(key, val);
            seen |= 16;
        } else if (key == "--rate-pps") {
            o.rate_pps = parse_uint<std::uint64_t>(key, val);
            seen |= 32;
        } else {
            usage("unknown option");
        }
    }
    if (seen != 63) usage("missing required option");
    if (o.count == 0 || o.instruments == 0) usage("--count and --instruments must be > 0");
    return o;
}

std::uint64_t now_ns(clockid_t clock) {
    timespec ts{};
    clock_gettime(clock, &ts);
    return static_cast<std::uint64_t>(ts.tv_sec) * kNsPerSec + static_cast<std::uint64_t>(ts.tv_nsec);
}

// Offset of packet `sent` from the start at `rate` pps, without overflowing sent * 1e9.
std::uint64_t pace_offset_ns(std::uint64_t sent, std::uint64_t rate) {
    return (sent / rate) * kNsPerSec + (sent % rate) * kNsPerSec / rate;
}

void sleep_until(std::uint64_t deadline_ns) {
    const timespec ts{static_cast<time_t>(deadline_ns / kNsPerSec), static_cast<long>(deadline_ns % kNsPerSec)};
    while (clock_nanosleep(CLOCK_MONOTONIC, TIMER_ABSTIME, &ts, nullptr) == EINTR) {
    }
}

}  // namespace

int main(int argc, char** argv) {
    const Options o = parse_args(argc, argv);
    shunt::EventGenerator gen(o.seed, o.instruments);

    if (o.dry_run) {
        for (int i = 0; i < 3; ++i) {
            const shunt::WireUpdate u = gen.next();
            std::printf("EVENT seq=%llu inst=%u price=%lld qty=%u side=%u\n",
                        static_cast<unsigned long long>(u.sequence), u.instrument_id,
                        static_cast<long long>(u.price_ticks), u.quantity, u.side);
        }
        return 0;
    }

    const int fd = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    if (fd < 0) {
        std::fprintf(stderr, "shunt-replay: socket: %s\n", std::strerror(errno));
        return kExitSetup;
    }

    std::array<std::array<std::byte, shunt::kWireSize>, kBatch> payloads{};
    std::array<iovec, kBatch> iov{};
    std::array<mmsghdr, kBatch> msgs{};
    std::array<shunt::WireUpdate, kBatch> events{};
    for (std::size_t i = 0; i < kBatch; ++i) {
        iov[i] = {payloads[i].data(), shunt::kWireSize};
        msgs[i].msg_hdr.msg_name = const_cast<sockaddr_in*>(&o.destination);
        msgs[i].msg_hdr.msg_namelen = sizeof(o.destination);
        msgs[i].msg_hdr.msg_iov = &iov[i];
        msgs[i].msg_hdr.msg_iovlen = 1;
    }

    std::uint64_t sent = 0;
    const std::uint64_t start = now_ns(CLOCK_MONOTONIC);
    while (sent < o.count) {
        const auto n = static_cast<std::size_t>(std::min<std::uint64_t>(kBatch, o.count - sent));
        for (std::size_t i = 0; i < n; ++i) events[i] = gen.next();
        if (o.rate_pps != 0) sleep_until(start + pace_offset_ns(sent, o.rate_pps));

        // Stamp each payload as it is encoded, right before this batch's sendmmsg.
        for (std::size_t i = 0; i < n; ++i) {
            events[i].origin_ns = now_ns(CLOCK_MONOTONIC_RAW);
            shunt::encode_wire(events[i], payloads[i]);
        }

        std::size_t done = 0;
        while (done < n) {
            const int r = sendmmsg(fd, msgs.data() + done, static_cast<unsigned>(n - done), 0);
            if (r > 0) {
                done += static_cast<std::size_t>(r);
            } else if (r < 0 && errno != EINTR && errno != ENOBUFS && errno != EAGAIN) {
                std::fprintf(stderr, "shunt-replay: sendmmsg: %s (sent=%llu)\n", std::strerror(errno),
                             static_cast<unsigned long long>(sent + done));
                close(fd);
                return kExitRuntime;
            }
        }
        sent += n;
    }
    const std::uint64_t elapsed = now_ns(CLOCK_MONOTONIC) - start;
    close(fd);

    std::printf("REPLAY sent=%llu elapsed_ns=%llu send_pps=%llu rate_pps=%llu seed=%llu instruments=%u\n",
                static_cast<unsigned long long>(sent), static_cast<unsigned long long>(elapsed),
                static_cast<unsigned long long>(elapsed ? sent * kNsPerSec / elapsed : 0),
                static_cast<unsigned long long>(o.rate_pps), static_cast<unsigned long long>(o.seed),
                o.instruments);
    return 0;
}
