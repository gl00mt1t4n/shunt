#include "shunt/af_xdp.hpp"

#include <bpf/bpf.h>
#include <bpf/libbpf.h>
#include <linux/if_link.h>
#include <net/if.h>
#include <netinet/in.h>

#include <cerrno>
#include <cstring>
#include <stdexcept>
#include <string>
#include <vector>

namespace shunt {
namespace {

[[noreturn]] void fail(const std::string& what, int err) {
    throw std::runtime_error(what + ": " + std::strerror(err < 0 ? -err : err));
}

}  // namespace

XdpProgram::XdpProgram(const char* object_path, unsigned ifindex, std::uint16_t udp_port)
    : ifindex_(ifindex) {
    obj_ = bpf_object__open_file(object_path, nullptr);
    if (!obj_) fail(std::string("open BPF object ") + object_path, errno);

    // Everything below may throw; the object must be closed on any failure.
    try {
        if (const int err = bpf_object__load(obj_)) fail("load BPF object", err);

        bpf_program* prog = bpf_object__find_program_by_name(obj_, "shunt_xdp");
        bpf_map* xsks = bpf_object__find_map_by_name(obj_, "xsks_map");
        bpf_map* config = bpf_object__find_map_by_name(obj_, "config_map");
        bpf_map* stats = bpf_object__find_map_by_name(obj_, "stats_map");
        if (!prog || !xsks || !config || !stats)
            throw std::runtime_error("BPF object lacks shunt_xdp/xsks_map/config_map/stats_map");
        xsks_map_fd_ = bpf_map__fd(xsks);
        stats_map_fd_ = bpf_map__fd(stats);

        const __u32 key = 0;
        const shunt_bpf_config cfg{htons(udp_port), 0};
        if (bpf_map_update_elem(bpf_map__fd(config), &key, &cfg, BPF_ANY) != 0) fail("write config_map", errno);

        char name[IF_NAMESIZE] = "?";
        if_indextoname(ifindex, name);
        if (const int err = bpf_xdp_attach(static_cast<int>(ifindex), bpf_program__fd(prog),
                                           XDP_FLAGS_DRV_MODE | XDP_FLAGS_UPDATE_IF_NOEXIST, nullptr))
            fail(std::string("native XDP attach failed on ") + name, err);
    } catch (...) {
        bpf_object__close(obj_);
        throw;
    }
}

XdpProgram::~XdpProgram() {
    bpf_xdp_detach(static_cast<int>(ifindex_), XDP_FLAGS_DRV_MODE, nullptr);
    bpf_object__close(obj_);
}

shunt_bpf_stats XdpProgram::stats() const {
    const int cpus = libbpf_num_possible_cpus();
    shunt_bpf_stats total{};
    if (cpus <= 0) return total;
    std::vector<shunt_bpf_stats> per_cpu(static_cast<std::size_t>(cpus));
    const __u32 key = 0;
    if (bpf_map_lookup_elem(stats_map_fd_, &key, per_cpu.data()) != 0) return total;
    for (const shunt_bpf_stats& s : per_cpu) {
        total.packets_seen += s.packets_seen;
        total.feed_packets += s.feed_packets;
        total.redirect_attempts += s.redirect_attempts;
        total.passed_packets += s.passed_packets;
    }
    return total;
}

}  // namespace shunt
