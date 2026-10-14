// SPDX-License-Identifier: GPL-2.0
// M0: passes every packet. M5 adds feed-port matching and AF_XDP redirect.
#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>

SEC("xdp")
int shunt_xdp(struct xdp_md *ctx)
{
	(void)ctx;
	return XDP_PASS;
}

char LICENSE[] SEC("license") = "GPL";
