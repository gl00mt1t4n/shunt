#pragma once
// libbpf-side pieces of af_xdp mode (architecture.md §9). Kept out of shunt.hpp so
// shunt_core stays free of libbpf.

#include "shunt/bpf_abi.h"

#include <cstdint>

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

    shunt_bpf_stats stats() const;  // summed across possible CPUs

private:
    bpf_object* obj_ = nullptr;
    unsigned ifindex_;
    int xsks_map_fd_ = -1;
    int stats_map_fd_ = -1;
};

}  // namespace shunt
