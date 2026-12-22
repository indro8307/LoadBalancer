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
#define AF_INET  2
#define ETH_ALEN 6

/* Bits of iphdr.frag_off (host byte order; compare with bpf_htons()). */
#define IP_MF     0x2000  /* "more fragments" flag */
#define IP_OFFSET 0x1fff  /* fragment offset, in 8-byte units */

/* Most VIPs at once. vip_map and vip_stats must have the same size, so that
 * every vip_id stored in vip_map is a valid index into vip_stats. */
#define MAX_VIPS 1024

#define BE1_IP 0x0a0a000b
#define BE1_PORT 0x1388
#define LB_IP 0x0a0a0002
#define LB_PORT 0x1389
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

static __always_inline __u16 csum_fold(__u32 csum)
{
	csum = (csum & 0xffff) + (csum >> 16);   // add the carry back in
	csum = (csum & 0xffff) + (csum >> 16);   // again: the first fold can carry
	return ~csum;                            // ones' complement
}

SEC("xdp")
int xdp_lb(struct xdp_md *ctx)
{
	void *data_end = (void *)(long)ctx->data_end;
	void *data     = (void *)(long)ctx->data;

	// First, parse the ethernet header.
	struct ethhdr *eth = data;
	if ((void *)(eth + 1) > data_end) {
		bpf_printk("xdp_lb: PASS, too short for Ethernet");
		return XDP_PASS;
	}

	if (eth->h_proto != bpf_htons(ETH_P_IP)) {
		// Not IPv4 (ARP, IPv6, ...), so it can't be for a VIP.
		bpf_printk("xdp_lb: PASS, not IPv4 (h_proto 0x%04x)", bpf_ntohs(eth->h_proto));
		return XDP_PASS;
	}

	// Then parse the IP header.
	struct iphdr *ip = (void *)(eth + 1);
	if ((void *)(ip + 1) > data_end) {
		bpf_printk("xdp_lb: PASS, too short for IPv4");
		return XDP_PASS;
	}

	// The IPv4 header is ihl 4-byte words long: 20 bytes, or up to 60 with
	// options. Below 20 is malformed.
	__u32 ip_hdr_len = ip->ihl * 4;
	if (ip_hdr_len < sizeof(*ip)) {
		bpf_printk("xdp_lb: PASS, bad ihl %d", ip->ihl);
		return XDP_PASS;
	}

	// Not handling fragmented packets in this stage.
	// Pass every fragment to the kernel
	if (ip->frag_off & bpf_htons(IP_MF | IP_OFFSET)) {
		bpf_printk("xdp_lb: PASS, IPv4 fragment");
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
	// ip + ip_hdr_len.
	if (ip->protocol == IPPROTO_TCP) {
		struct tcphdr *tcp = (void *)(ip_hdr_len + (void *)ip);
		if ((void *)(tcp + 1) > data_end) {
			bpf_printk("xdp_lb: PASS, too short for TCP");
			return XDP_PASS;
		}
		key.port = tcp->dest;
	} else if (ip->protocol == IPPROTO_UDP) {
		struct udphdr *udp = (void *)(ip_hdr_len + (void *)ip);
		if ((void *)(udp + 1) > data_end) {
			bpf_printk("xdp_lb: PASS, too short for UDP");
			return XDP_PASS;
		}
		key.port = udp->dest;
	}

	// Is the destination a VIP? If not, let the kernel handle the packet.
	struct vip_meta *meta = bpf_map_lookup_elem(&vip_map, &key);
	if (!meta) {
		bpf_printk("xdp_lb: PASS, not a VIP (dst %pI4 port %d proto %d)",
			   &key.ip_addr, bpf_ntohs(key.port), key.protocol);
		return XDP_PASS;
	}

	// Make room for the new outer IPv4 header (20 bytes) between ETH and inner IPv4
	int outer_hdr_len = sizeof(struct iphdr) + sizeof(struct udphdr);
	int adj = bpf_xdp_adjust_head(ctx, 0 - outer_hdr_len);
	if (adj < 0) {
		bpf_printk("Failed to adjust packet head");
		return XDP_ABORTED;
	}

	// Recompute packet pointers after adjusting headed
	void *new_data_end = (void *)(long)ctx->data_end;
	void *new_data = (void *)(long)ctx->data;

	// Re-parse Ethernet header
	struct ethhdr *new_eth = new_data;
	if ((void *)(new_eth + 1) > new_data_end) {
		bpf_printk("xdp_lb: ABORTED, too short for new Ethernet");
		return XDP_ABORTED;
	}

	// Outer IPv4 header lives right after Ethernet
	struct iphdr *outer = (void *)(new_eth + 1);
	if ((void *)(outer + 1) > new_data_end) {
		bpf_printk("xdp_lb: ABORTED, too short for outer IPv4");
		return XDP_ABORTED;
	}

	// Outer UDP header lives right after the outer IPv4 header
	struct udphdr *outer_udp = (void *)(outer + 1);
	if ((void *)(outer_udp + 1) > new_data_end) {
		bpf_printk("xdp_lb: ABORTED, too short for outer UDP");
		return XDP_ABORTED;
	}

	// get the inner IP header pointer
	struct iphdr *inner = (void *)(outer_udp + 1);
	if ((void *)(inner + 1) > new_data_end) {
		bpf_printk("xdp_lb: ABORTED, too short for inner IPv4");
		return XDP_ABORTED;
	}

	// Build OUTER UDP header
	__u16 inner_len = bpf_ntohs(inner->tot_len);
	outer_udp->source = bpf_htons(LB_PORT);
	outer_udp->dest = bpf_htons(BE1_PORT);
	outer_udp->len = bpf_htons(sizeof(struct udphdr) + inner_len);
	outer_udp->check = 0;

	// Build OUTER IPv4 header
	__u16 outer_len = sizeof(struct iphdr) + sizeof(struct udphdr) + inner_len;
	outer->version = 4;
	outer->ihl = 5; // 20 bytes
	outer->tos = 0;
	outer->tot_len = bpf_htons(outer_len);
	outer->id = 0;
	outer->frag_off = 0;
	outer->ttl = 64;
	outer->protocol = IPPROTO_UDP;
	outer->saddr = bpf_htonl(LB_IP);
	outer->daddr = bpf_htonl(BE1_IP);
	// Compute the outer IPv4 header checksum
	outer->check = 0;   // must be 0 while summing
	__s64 sum = bpf_csum_diff(0, 0, (__be32 *)outer, sizeof(*outer), 0);
	if (sum < 0) {
		bpf_printk("xdp_lb: ABORTED, csum_diff failed (%lld)", sum);
		return XDP_ABORTED;
	}
	outer->check = csum_fold(sum);

	// Perform a FIB lookup
	struct bpf_fib_lookup fib = {};
    fib.family      = AF_INET;
    fib.tos         = outer->tos;
    fib.l4_protocol = outer->protocol;
    fib.sport       = 0;
    fib.dport       = 0;
    fib.tot_len     = bpf_ntohs(outer->tot_len);
    fib.ipv4_src    = outer->saddr;
    fib.ipv4_dst    = outer->daddr;
    fib.ifindex     = ctx->ingress_ifindex;

    // 4. Perform the FIB + Neighbor lookup
    int rc = bpf_fib_lookup(ctx, &fib, sizeof(fib), 0);

    // Debug: dump every field of fib after the lookup. Several fields are
    // unions whose meaning changes once the lookup has run: tot_len becomes
    // mtu_result, tos becomes rt_metric, and mark is overwritten by smac.
    /*bpf_printk("xdp_lb: fib rc %d family %d l4_protocol %d",
               rc, fib.family, fib.l4_protocol);
    bpf_printk("xdp_lb: fib sport %d dport %d tot_len/mtu_result %d",
               bpf_ntohs(fib.sport), bpf_ntohs(fib.dport), fib.tot_len);
    bpf_printk("xdp_lb: fib ifindex %d tos/rt_metric %u",
               fib.ifindex, fib.rt_metric);
    bpf_printk("xdp_lb: fib ipv4_src %pI4 ipv4_dst %pI4",
               &fib.ipv4_src, &fib.ipv4_dst);
    bpf_printk("xdp_lb: fib h_vlan_proto 0x%04x h_vlan_TCI %d (tbid %u)",
               bpf_ntohs(fib.h_vlan_proto), bpf_ntohs(fib.h_vlan_TCI), fib.tbid);
    bpf_printk("xdp_lb: fib smac %02x:%02x:%02x:%02x:%02x:%02x",
               fib.smac[0], fib.smac[1], fib.smac[2],
               fib.smac[3], fib.smac[4], fib.smac[5]);
    bpf_printk("xdp_lb: fib dmac %02x:%02x:%02x:%02x:%02x:%02x",
               fib.dmac[0], fib.dmac[1], fib.dmac[2],
               fib.dmac[3], fib.dmac[4], fib.dmac[5]);*/

    if (rc != BPF_FIB_LKUP_RET_SUCCESS) {
        bpf_printk("xdp_lb: ABORTED, fib_lookup rc %d", rc);
        return XDP_ABORTED;
    }

	// Rewrite L2 MAC addresses with resolved next-hop MACs
	__builtin_memcpy(new_eth->h_dest, fib.dmac, ETH_ALEN);
	__builtin_memcpy(new_eth->h_source, fib.smac, ETH_ALEN);
	new_eth->h_proto = bpf_htons(ETH_P_IP);

	// Update the VIP statistics. If vip_id is out of range the lookup
	// returns NULL, so a bad entry in vip_map can't cause an invalid access.
	struct counters *stats = bpf_map_lookup_elem(&vip_stats, &meta->vip_id);
	if (stats) {
		stats->packets++;
		stats->bytes += data_end - data;
	}

	bpf_printk("xdp_lb: TX to %pI4, ifindex %d, outer len %d",
		   &outer->daddr, fib.ifindex, outer_len);
	return XDP_TX;
}

/* GPL is required to call GPL-only helpers; the kernel checks this string. */
char LICENSE[] SEC("license") = "GPL";
