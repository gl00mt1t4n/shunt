// shunt-recv: feed receiver (architecture.md §6, §9, §10). UDP baseline mode.
#include "shunt/shunt.hpp"

#include <arpa/inet.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <cerrno>
#include <charconv>
#include <csignal>
#include <cstdio>
#include <cstring>
#include <ctime>
#include <string>
#include <string_view>

namespace {

constexpr int kExitCli = 2, kExitSetup = 3, kExitRuntime = 4;
constexpr std::uint64_t kNsPerMs = 1'000'000ULL;
constexpr int kUdpRcvbufBytes = 4 << 20;

volatile std::sig_atomic_t g_stop = 0;
void on_signal(int) { g_stop = 1; }

struct Options {
    std::string mode;
    sockaddr_in bind{};
    std::uint32_t instruments = 0;
    std::uint64_t expected_count = 0, idle_timeout_ms = 0, max_runtime_ms = 0;
};

[[noreturn]] void usage(const char* why) {
    std::fprintf(stderr,
                 "shunt-recv: %s\n"
                 "usage: shunt-recv --mode udp --bind IPv4 --port PORT --instruments N\n"
                 "                  --expected-count N --idle-timeout-ms N --max-runtime-ms N\n",
                 why);
    std::exit(kExitCli);
}

template <typename T>
T parse_uint(std::string_view text) {
    T v{};
    const auto [end, ec] = std::from_chars(text.data(), text.data() + text.size(), v);
    if (ec != std::errc{} || end != text.data() + text.size()) usage("invalid number");
    return v;
}

Options parse_args(int argc, char** argv) {
    Options o;
    o.bind.sin_family = AF_INET;
    unsigned seen = 0;  // bitmask of required options
    for (int i = 1; i < argc; ++i) {
        const std::string_view key = argv[i];
        if (i + 1 >= argc) usage("missing value");
        const std::string_view val = argv[++i];
        if (key == "--mode") {
            if (val != "udp") usage("--mode must be udp");
            o.mode = val;
            seen |= 1;
        } else if (key == "--bind") {
            if (inet_pton(AF_INET, argv[i], &o.bind.sin_addr) != 1) usage("bad --bind IPv4");
            seen |= 2;
        } else if (key == "--port") {
            const auto port = parse_uint<std::uint16_t>(val);
            if (port == 0) usage("--port must be 1-65535");
            o.bind.sin_port = htons(port);
            seen |= 4;
        } else if (key == "--instruments") {
            o.instruments = parse_uint<std::uint32_t>(val);
            seen |= 8;
        } else if (key == "--expected-count") {
            o.expected_count = parse_uint<std::uint64_t>(val);
            seen |= 16;
        } else if (key == "--idle-timeout-ms") {
            o.idle_timeout_ms = parse_uint<std::uint64_t>(val);
            seen |= 32;
        } else if (key == "--max-runtime-ms") {
            o.max_runtime_ms = parse_uint<std::uint64_t>(val);
            seen |= 64;
        } else {
            usage("unknown option");
        }
    }
    if (seen != 127) usage("missing required option");
    if (o.instruments == 0 || o.expected_count == 0) usage("--instruments and --expected-count must be > 0");
    if (o.idle_timeout_ms == 0 || o.max_runtime_ms == 0) usage("timeouts must be > 0");
    return o;
}

std::uint64_t now_ns(clockid_t clock) {
    timespec ts{};
    clock_gettime(clock, &ts);
    return static_cast<std::uint64_t>(ts.tv_sec) * 1'000'000'000ULL + static_cast<std::uint64_t>(ts.tv_nsec);
}

// Poll timeout honoring both stop rules: idle (only after the first packet) and the hard cap.
int poll_timeout_ms(const Options& o, std::uint64_t ready_ns, bool got_packet) {
    const std::uint64_t elapsed_ms = (now_ns(CLOCK_MONOTONIC) - ready_ns) / kNsPerMs;
    if (elapsed_ms >= o.max_runtime_ms) return 0;
    std::uint64_t t = o.max_runtime_ms - elapsed_ms;
    if (got_packet) t = std::min(t, o.idle_timeout_ms);
    return static_cast<int>(std::min<std::uint64_t>(t, INT32_MAX));
}

void print_result(const char* receiver, shunt::FeedProcessor& p, const std::string& mode_fields) {
    const shunt::Metrics& m = p.metrics();
    const shunt::SequenceStats& s = p.sequence_stats();
    const std::int64_t p50 = p.latency_percentile(50), p99 = p.latency_percentile(99);
    std::printf(
        "RESULT receiver=%s packets_seen=%llu bytes_seen=%llu valid_updates=%llu invalid_payloads=%llu "
        "latency_invalid=%llu late_or_duplicate=%llu state_updates=%llu gap_events=%llu missing_sequences=%llu "
        "first_sequence=%llu last_sequence=%llu active_window_ns=%llu p50_latency_ns=%lld p99_latency_ns=%lld "
        "state_checksum=%llu %s\n",
        receiver, static_cast<unsigned long long>(m.packets_seen), static_cast<unsigned long long>(m.bytes_seen),
        static_cast<unsigned long long>(m.valid_updates), static_cast<unsigned long long>(m.invalid_payloads),
        static_cast<unsigned long long>(m.latency_invalid), static_cast<unsigned long long>(s.late_or_duplicate),
        static_cast<unsigned long long>(m.state_updates), static_cast<unsigned long long>(s.gap_events),
        static_cast<unsigned long long>(s.missing_sequences), static_cast<unsigned long long>(s.first_sequence),
        static_cast<unsigned long long>(s.last_sequence),
        static_cast<unsigned long long>(m.last_receive_ns - m.first_receive_ns), static_cast<long long>(p50),
        static_cast<long long>(p99), static_cast<unsigned long long>(p.state_checksum()), mode_fields.c_str());
    std::fflush(stdout);
}

int run_udp(const Options& o) {
    const int fd = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    if (fd < 0) {
        std::fprintf(stderr, "shunt-recv: socket: %s\n", std::strerror(errno));
        return kExitSetup;
    }
    // SO_RCVBUFFORCE (root) bypasses net.core.rmem_max; otherwise SO_RCVBUF is capped by it.
    if (setsockopt(fd, SOL_SOCKET, SO_RCVBUFFORCE, &kUdpRcvbufBytes, sizeof(kUdpRcvbufBytes)) != 0)
        setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &kUdpRcvbufBytes, sizeof(kUdpRcvbufBytes));
    int rcvbuf = 0;
    socklen_t len = sizeof(rcvbuf);
    getsockopt(fd, SOL_SOCKET, SO_RCVBUF, &rcvbuf, &len);
    if (bind(fd, reinterpret_cast<const sockaddr*>(&o.bind), sizeof(o.bind)) != 0) {
        std::fprintf(stderr, "shunt-recv: bind: %s\n", std::strerror(errno));
        close(fd);
        return kExitSetup;
    }

    shunt::FeedProcessor processor(o.instruments, o.expected_count);
    std::array<std::byte, 2048> buf{};
    char addr[INET_ADDRSTRLEN];
    inet_ntop(AF_INET, &o.bind.sin_addr, addr, sizeof(addr));
    std::printf("READY receiver=udp bind=%s port=%u\n", addr, ntohs(o.bind.sin_port));
    std::fflush(stdout);

    const std::uint64_t ready_ns = now_ns(CLOCK_MONOTONIC);
    pollfd pfd{fd, POLLIN, 0};
    while (!g_stop) {
        const int r = poll(&pfd, 1, poll_timeout_ms(o, ready_ns, processor.metrics().packets_seen != 0));
        if (r == 0) break;  // idle or max-runtime timeout: normal completion
        if (r < 0) {
            if (errno == EINTR) continue;
            std::fprintf(stderr, "shunt-recv: poll: %s\n", std::strerror(errno));
            close(fd);
            return kExitRuntime;
        }
        // Drain everything queued; each datagram is still its own recvfrom (the ordinary path).
        for (;;) {
            const ssize_t n = recvfrom(fd, buf.data(), buf.size(), MSG_DONTWAIT, nullptr, nullptr);
            if (n < 0) {
                if (errno == EAGAIN || errno == EINTR) break;
                std::fprintf(stderr, "shunt-recv: recvfrom: %s\n", std::strerror(errno));
                close(fd);
                return kExitRuntime;
            }
            const std::uint64_t t = now_ns(CLOCK_MONOTONIC_RAW);
            processor.process(std::span(buf.data(), static_cast<std::size_t>(n)), t);
        }
    }
    close(fd);

    print_result("udp", processor,
                 "udp_rcvbuf=" + std::to_string(rcvbuf) +
                     " xdp_packets_seen=- xdp_feed_packets=- xdp_redirect_attempts=- xdp_passed_packets=-"
                     " afxdp_rx_dropped=- afxdp_rx_invalid_descs=- afxdp_rx_ring_full=-"
                     " afxdp_rx_fill_ring_empty_descs=- afxdp_multibuf_drops=-");
    return 0;
}

}  // namespace

int main(int argc, char** argv) {
    const Options o = parse_args(argc, argv);
    struct sigaction sa {};
    sa.sa_handler = on_signal;  // no SA_RESTART: poll returns EINTR and the loop sees g_stop
    sigaction(SIGINT, &sa, nullptr);
    sigaction(SIGTERM, &sa, nullptr);
    return run_udp(o);
}
