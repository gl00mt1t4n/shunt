// SPDX-License-Identifier: GPL-2.0
// Diverts IPv4/UDP packets for the configured feed port into the AF_XDP socket on this
// RX queue; everything else continues up the normal stack (architecture.md §8).
#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/in.h>
#include <linux/ip.h>
#include <linux/udp.h>
#include <bpf/bpf_endian.h>
#include <bpf/bpf_helpers.h>

#include "shunt/bpf_abi.h"

struct {
	__uint(type, BPF_MAP_TYPE_XSKMAP);
	__uint(max_entries, SHUNT_XSK_MAX_QUEUES);
	__type(key, __u32);
	__type(value, __u32);
} xsks_map SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct shunt_bpf_config);
} config_map SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct shunt_bpf_stats);
} stats_map SEC(".maps");

SEC("xdp")
int shunt_xdp(struct xdp_md *ctx)
{
	void *data = (void *)(long)ctx->data;
	void *data_end = (void *)(long)ctx->data_end;
	__u32 key = 0;

	struct shunt_bpf_stats *stats = bpf_map_lookup_elem(&stats_map, &key);
	struct shunt_bpf_config *cfg = bpf_map_lookup_elem(&config_map, &key);
	if (!stats || !cfg)
		return XDP_PASS;
	stats->packets_seen++; /* per-CPU slot: no atomics needed */

	struct ethhdr *eth = data;
	if ((void *)(eth + 1) > data_end || eth->h_proto != bpf_htons(ETH_P_IP))
		goto pass;

	struct iphdr *ip = (void *)(eth + 1);
	if ((void *)(ip + 1) > data_end || ip->version != 4 || ip->ihl < 5)
		goto pass;
	if ((void *)ip + ip->ihl * 4 > data_end || ip->protocol != IPPROTO_UDP)
		goto pass;

	struct udphdr *udp = (void *)ip + ip->ihl * 4;
	if ((void *)(udp + 1) > data_end || udp->dest != cfg->udp_dst_port)
		goto pass;

	stats->feed_packets++;
	stats->redirect_attempts++;
	/* No socket registered for this queue => falls back to XDP_PASS. */
	return bpf_redirect_map(&xsks_map, ctx->rx_queue_index, XDP_PASS);

pass:
	stats->passed_packets++;
	return XDP_PASS;
}

char LICENSE[] SEC("license") = "GPL";
