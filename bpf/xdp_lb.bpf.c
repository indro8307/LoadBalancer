// SPDX-License-Identifier: GPL-2.0
/*
 * Stage 1: XDP load balancer, parse and classify.
 *
 * Parses Ethernet, IPv4 and TCP/UDP, then looks the packet up in vip_map
 * by {destination IP, destination port, protocol}. Packets for a VIP are
 * counted in vip_stats; everything else goes to the kernel untouched. All
 * packets get XDP_PASS for now.
 *
 * Protocols without ports (ICMP, ...) are looked up with port 0.
 */
#include "vmlinux.h"          /* every kernel type, generated from BTF */
#include <bpf/bpf_helpers.h>  /* SEC(), __uint(), bpf_map_lookup_elem() */
#include <bpf/bpf_endian.h>   /* bpf_htons(): host to network byte order */

/* #defines are not in BTF, so vmlinux.h does not have them. */
#define ETH_P_IP 0x0800

/* Bits of iphdr.frag_off (host byte order; compare with bpf_htons()). */
#define IP_MF     0x2000  /* "more fragments" flag */
#define IP_OFFSET 0x1fff  /* fragment offset, in 8-byte units */

/* Most VIPs at once. vip_map and vip_stats must have the same size, so that
 * every vip_id stored in vip_map is a valid index into vip_stats. */
#define MAX_VIPS 1024

/*
 * vip_map key. Fields are in network byte order, as on the wire, so the
 * program can copy them from the packet without converting. Whoever adds
 * a VIP must use the same order.
 */
struct vip_map_key {
	__u32 ip_addr;   /* network byte order, e.g. 192.168.100.1 = c0 a8 64 01 */
	__u16 port;      /* network byte order, e.g. 80 = 00 50 */
	__u8  protocol;  /* IPPROTO_TCP = 6, IPPROTO_UDP = 17 */
	__u8  pad;       /* always 0: hash keys compare every byte */
};

/* vip_map value: what we know about a VIP. Later stages add backend info. */
struct vip_meta {
	__u32 vip_id;    /* index into vip_stats, 0 .. MAX_VIPS-1 */
};

struct counters {
	__u64 packets;
	__u64 bytes;
};

/* Configuration: which {IP, port, protocol} combinations are VIPs. */
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, MAX_VIPS);
	__type(key, struct vip_map_key);
	__type(value, struct vip_meta);
} vip_map SEC(".maps");

/* Per-VIP counters, indexed by vip_id. Per-CPU, so no atomics are needed. */
struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, MAX_VIPS);
	__type(key, __u32);   /* vip_id */
	__type(value, struct counters);
} vip_stats SEC(".maps");

SEC("xdp")
int xdp_lb(struct xdp_md *ctx)
{
	void *data_end = (void *)(long)ctx->data_end;
	void *data     = (void *)(long)ctx->data;

	// First, parse the ethernet header.
	struct ethhdr *eth = data;
	if ((void *)(eth + 1) > data_end) {
		return XDP_PASS;
	}

	if (eth->h_proto != bpf_htons(ETH_P_IP)) {
		// Not IPv4 (ARP, IPv6, ...), so it can't be for a VIP.
		return XDP_PASS;
	}

	// Then parse the IP header.
	struct iphdr *ip = (void *)(eth + 1);
	if ((void *)(ip + 1) > data_end) {
		return XDP_PASS;
	}

	// The IPv4 header is ihl 4-byte words long: 20 bytes, or up to 60 with
	// options. Below 20 is malformed. 
	__u32 ip_hdr_len = ip->ihl * 4;
	if (ip_hdr_len < sizeof(*ip)) {
		return XDP_PASS;
	}

	// Not handling fragmented packets in this stage.
	// Pass every fragment to the kernel
	if (ip->frag_off & bpf_htons(IP_MF | IP_OFFSET)) {
		return XDP_PASS;
	}

	// Build the key. memset zeroes the pad byte too: the compiler doesn't
	// have to initialise padding, and the hash compares every byte.
	struct vip_map_key key;
	__builtin_memset(&key, 0, sizeof(key));
	key.ip_addr = ip->daddr;
	key.port = 0; // ICMP and other protocols have no port, so it stays 0
	key.protocol = ip->protocol;

	// TCP and UDP: the header starts right after the IP header, at
	// ip + ip_hdr_len. The tcp + 1 / udp + 1 checks also prove that the
	// whole IP header, options included, is inside the packet.
	if (ip->protocol == IPPROTO_TCP) {
		struct tcphdr *tcp = (void *)(ip_hdr_len + (void *)ip);
		if ((void *)(tcp + 1) > data_end) {
			return XDP_PASS;
		}
		key.port = tcp->dest;
	} else if (ip->protocol == IPPROTO_UDP) {
		struct udphdr *udp = (void *)(ip_hdr_len + (void *)ip);
		if ((void *)(udp + 1) > data_end) {
			return XDP_PASS;
		}
		key.port = udp->dest;
	}

	// Is the destination a VIP? If not, let the kernel handle the packet.
	struct vip_meta *meta = bpf_map_lookup_elem(&vip_map, &key);
	if (!meta) {
		return XDP_PASS;
	}

	// Update the VIP statistics. If vip_id is out of range the lookup
	// returns NULL, so a bad entry in vip_map can't cause an invalid access.
	struct counters *stats = bpf_map_lookup_elem(&vip_stats, &meta->vip_id);
	if (stats) {
		stats->packets++;
		stats->bytes += data_end - data;
	}

	return XDP_PASS;
}

/* GPL is required to call GPL-only helpers; the kernel checks this string. */
char LICENSE[] SEC("license") = "GPL";
