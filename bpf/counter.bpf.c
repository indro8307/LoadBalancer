// SPDX-License-Identifier: GPL-2.0
/*
 * Stage 0: XDP packet counter.
 *
 * Counts every frame that arrives on the interface, bucketed by protocol,
 * in a per-CPU array. Always returns XDP_PASS, so it observes traffic
 * without changing it.
 *
 * Read the counters with:
 *   sudo bpftool map dump name proto_stats      (raw, one value per CPU)
 *   make stats                                  (summed across CPUs)
 */
#include "vmlinux.h"          /* every kernel type, generated from BTF */
#include <bpf/bpf_helpers.h>  /* SEC(), __uint(), bpf_map_lookup_elem() */
#include <bpf/bpf_endian.h>   /* bpf_htons(): network byte order */

/* #defines are not in BTF, so vmlinux.h does not have them. */
#define ETH_P_IP   0x0800
#define ETH_P_ARP  0x0806
#define ETH_P_IPV6 0x86DD

/*
 * Map keys. Using an enum as the key type means bpftool prints the
 * names (PB_TCP) instead of numbers when it dumps the map with BTF.
 */
enum proto_bucket {
	PB_L2_OTHER = 0, /* not ARP/IPv4/IPv6, or too short to parse */
	PB_ARP,
	PB_IPV6,
	PB_ICMP,
	PB_TCP,
	PB_UDP,
	PB_IPV4_OTHER,
	PB_MAX,
};

struct counters {
	__u64 packets;
	__u64 bytes;
};

/*
 * PERCPU_ARRAY: each CPU gets its own copy of every slot. A CPU only ever
 * touches its own copy, so `c->packets++` needs no atomic instruction and
 * no cache line bounces between cores. Userspace sums the copies.
 */
struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, PB_MAX);
	__type(key, enum proto_bucket);
	__type(value, struct counters);
} proto_stats SEC(".maps");

static __always_inline enum proto_bucket classify(void *data, void *data_end)
{
	struct ethhdr *eth = data;

	/*
	 * The verifier rule: before reading any byte of the packet you must
	 * prove that byte is below data_end. Delete this check and the
	 * program is rejected with "invalid access to packet".
	 */
	if ((void *)(eth + 1) > data_end)
		return PB_L2_OTHER;

	/* h_proto is big-endian on the wire; compare against a swapped constant. */
	if (eth->h_proto == bpf_htons(ETH_P_ARP))
		return PB_ARP;
	if (eth->h_proto == bpf_htons(ETH_P_IPV6))
		return PB_IPV6;
	if (eth->h_proto != bpf_htons(ETH_P_IP))
		return PB_L2_OTHER;

	struct iphdr *ip = (void *)(eth + 1);
	if ((void *)(ip + 1) > data_end)
		return PB_L2_OTHER;

	switch (ip->protocol) {
	case IPPROTO_ICMP:
		return PB_ICMP;
	case IPPROTO_TCP:
		return PB_TCP;
	case IPPROTO_UDP:
		return PB_UDP;
	default:
		return PB_IPV4_OTHER;
	}
}

SEC("xdp")
int xdp_count(struct xdp_md *ctx)
{
	/* ctx->data and ctx->data_end are 32-bit offsets the kernel rewrites
	 * into real pointers; the (long) cast is the standard idiom. */
	void *data = (void *)(long)ctx->data;
	void *data_end = (void *)(long)ctx->data_end;

	enum proto_bucket key = classify(data, data_end);

	/* The lookup can return NULL as far as the verifier knows,
	 * so the NULL check is mandatory even for an array. */
	struct counters *c = bpf_map_lookup_elem(&proto_stats, &key);
	if (c) {
		c->packets++;
		c->bytes += data_end - data;
	}

	return XDP_PASS;
}

/* GPL is required to call GPL-only helpers; the kernel checks this string. */
char LICENSE[] SEC("license") = "GPL";
