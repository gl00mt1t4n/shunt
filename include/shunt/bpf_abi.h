/* Shared between bpf/shunt_kern.bpf.c and user space (architecture.md §8). */
#ifndef SHUNT_BPF_ABI_H
#define SHUNT_BPF_ABI_H

#include <linux/types.h>

#define SHUNT_XSK_MAX_QUEUES 64

struct shunt_bpf_config {
	__u16 udp_dst_port; /* network byte order */
	__u16 reserved;
};

struct shunt_bpf_stats {
	__u64 packets_seen;
	__u64 feed_packets;
	__u64 redirect_attempts;
	__u64 passed_packets;
};

#endif
