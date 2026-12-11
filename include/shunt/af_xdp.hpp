#pragma once
// af_xdp mode: libbpf loader and the direct-UAPI AF_XDP socket (architecture.md §7, §9).
// Kept out of shunt.hpp so shunt_core stays free of libbpf and AF_XDP.

#include "shunt/bpf_abi.h"
#include "shunt/shunt.hpp"

#include <linux/if_xdp.h>

#include <cstddef>
#include <cstdint>
#include <span>

struct bpf_object;

namespace shunt {

// Loads bpf/shunt_kern.bpf.o, configures the feed port, and attaches it in native
// (driver) mode. Never falls back to generic/SKB mode. Detaches on destruction.
// Throws std::runtime_error on any setup failure, after undoing completed steps.
class XdpProgram {
public:
    XdpProgram(const char* object_path, unsigned ifindex, std::uint16_t udp_port);
    ~XdpProgram();
    XdpProgram(const XdpProgram&) = delete;
    XdpProgram& operator=(const XdpProgram&) = delete;

    void register_xsk(std::uint32_t queue_id, int xsk_fd);  // feed packets on queue_id now redirect
    shunt_bpf_stats stats() const;                          // summed across possible CPUs

private:
    bpf_object* obj_ = nullptr;
    unsigned ifindex_;
    int xsks_map_fd_ = -1;
    int stats_map_fd_ = -1;
};

// Receive-only AF_XDP socket on one queue, implemented on <linux/if_xdp.h> directly
// (libxdp is not installed). Throws std::runtime_error on setup failure after undoing
// completed steps. One thread owns it; the hot path never allocates or syscalls except
// the fill-ring wakeup the kernel asks for.
class AfXdpSocket {
public:
    static constexpr std::uint32_t kFrameSize = 2048;
    static constexpr std::uint32_t kFrameCount = 4096;
    static constexpr std::uint32_t kRxRingSize = 2048;
    static constexpr std::uint32_t kFillRingSize = kFrameCount;  // holds every frame: refill never waits
    static constexpr std::uint32_t kCompRingSize = 64;           // bind needs it; RX-only never reads it

    AfXdpSocket(unsigned ifindex, std::uint32_t queue_id, std::uint16_t bind_flags);
    ~AfXdpSocket() { release(); }
    AfXdpSocket(const AfXdpSocket&) = delete;
    AfXdpSocket& operator=(const AfXdpSocket&) = delete;

    int fd() const noexcept { return fd_; }

    // Passes up to `max` received frames (whole Ethernet frames) to on_frame, then returns
    // them to the fill ring. The span is valid only during the call. Returns frames consumed.
    template <typename F>
    std::uint32_t receive(std::uint32_t max, F&& on_frame) noexcept;

    xdp_statistics statistics() const;  // throws std::runtime_error if getsockopt fails

private:
    struct Ring {
        std::uint32_t* producer = nullptr;
        std::uint32_t* consumer = nullptr;
        std::uint32_t* flags = nullptr;
        void* desc = nullptr;
        void* map = nullptr;
        std::size_t map_len = 0;
    };

    void map_ring(Ring& ring, const xdp_ring_offset& off, std::uint32_t size, std::size_t entry_size,
                  std::uint64_t pgoff, const char* name);
    void wake() noexcept;
    void release() noexcept;

    std::byte* umem_ = nullptr;
    int fd_ = -1;
    Ring rx_, fill_, comp_;
};

template <typename F>
std::uint32_t AfXdpSocket::receive(std::uint32_t max, F&& on_frame) noexcept {
    const std::uint32_t rx_cons = *rx_.consumer;  // we are the only consumer
    const std::uint32_t avail = ring_used(__atomic_load_n(rx_.producer, __ATOMIC_ACQUIRE), rx_cons);
    const std::uint32_t n = avail < max ? avail : max;
    if (n == 0) return 0;

    const auto* descs = static_cast<const xdp_desc*>(rx_.desc);
    auto* fills = static_cast<std::uint64_t*>(fill_.desc);
    const std::uint32_t fill_prod = *fill_.producer;  // we are the only producer
    for (std::uint32_t i = 0; i < n; ++i) {
        const xdp_desc& d = descs[ring_slot(rx_cons + i, kRxRingSize)];
        on_frame(std::span<const std::byte>(umem_ + d.addr, d.len));
        // Without XDP_USE_SG the kernel drops multi-buffer frames, so every descriptor is a
        // whole packet. Recycle the chunk base (addr may carry an in-chunk data offset).
        fills[ring_slot(fill_prod + i, kFillRingSize)] = d.addr & ~std::uint64_t{kFrameSize - 1};
    }
    // Frames are handed back only after on_frame is done with them.
    __atomic_store_n(rx_.consumer, rx_cons + n, __ATOMIC_RELEASE);
    __atomic_store_n(fill_.producer, fill_prod + n, __ATOMIC_RELEASE);
    if (__atomic_load_n(fill_.flags, __ATOMIC_ACQUIRE) & XDP_RING_NEED_WAKEUP) wake();
    return n;
}

}  // namespace shunt
