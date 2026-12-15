# Stage 1: parse packets and recognise VIP traffic

Stage 1 runs on the lab from [Stage 0](stage-0.md): build it and create the lab there first. All commands run from the project folder.

Stage 1 starts our own load balancer, [bpf/xdp_lb.bpf.c](../bpf/xdp_lb.bpf.c). It doesn't balance anything yet. It reads each packet's headers, decides whether the packet is for a VIP, and counts VIP packets. Every packet still gets `XDP_PASS`, so IPVS keeps doing the actual load balancing in the lab.

**Status:** Ethernet and IPv4 are parsed, and VIPs are matched on destination IP and protocol. **Ports are not parsed yet**, so VIPs are added with port `0`. Parsing TCP/UDP ports is the next step.

## What the program does

For each packet arriving on lb's `veth0`:

1. **Ethernet:** check the 14-byte header is inside the packet. If the EtherType isn't IPv4 (ARP, IPv6, ...), return `XDP_PASS`.
2. **IPv4:** check the 20-byte header is inside the packet.
3. **Build the key** `{destination IP, port, protocol}` and look it up in `vip_map`. Not found means not a VIP, so return `XDP_PASS`.
4. **Count it:** add the packet to `vip_stats` at the VIP's ID, then return `XDP_PASS`.

## The maps

```
vip_map    HASH          {ip, port, proto, pad}  ->  {vip_id}
vip_stats  PERCPU_ARRAY  vip_id                  ->  {packets, bytes}
```

| Map | Type | Holds | Written by |
| --- | --- | --- | --- |
| `vip_map` | Hash | Which `{IP, port, protocol}` combinations are VIPs, and each one's ID | You, with `bpftool` (later: the Go control plane) |
| `vip_stats` | Per-CPU array | Packets and bytes per VIP, indexed by `vip_id` | The XDP program |

Why two maps instead of keeping the counters in `vip_map`:
- **Configuration and counters stay apart.** Updating a VIP's settings would otherwise reset its counters, because updating a per-CPU value replaces it on every CPU.
- **One hash lookup per packet.** An array lookup is only an address calculation.
- **No entry lifecycle for stats.** Array slots exist from the start, all zero, so nothing has to create or delete them.
- **The ID is needed anyway.** In stage 3 each VIP's consistent-hashing table will live in a slice of one big array, found by `vip_id`.

Both maps are sized by `MAX_VIPS` (1024), so every `vip_id` is a valid index into `vip_stats`.

## Key layout and byte order

The key is 8 bytes. Every byte counts, because a hash map compares the whole key, padding included. The program zeroes the key with `memset` before filling it in, because the compiler doesn't have to initialise padding.

| Field | Size | Byte order | Example: 192.168.100.1, TCP |
| --- | --- | --- | --- |
| `ip_addr` | 4 | network (as on the wire) | `c0 a8 64 01` |
| `port` | 2 | network | `00 00` (port 80 would be `00 50`) |
| `protocol` | 1 | – | `06` (TCP), `11` (UDP) |
| `pad` | 1 | – | `00` |

The value, `vip_id`, is an ordinary number in the CPU's **host** byte order: ID 0 is `00 00 00 00`, ID 1 is `01 00 00 00` on x86.

The key fields stay in network byte order, so the program can copy them straight from the packet without converting them.

## 1. Build it and run the verifier

```bash
make
sudo bpftool prog load build/xdp_lb.bpf.o /sys/fs/bpf/xdp_lb_test    # loads it, so the verifier runs
sudo rm /sys/fs/bpf/xdp_lb_test                                      # remove the test pin
```

`make` only compiles. The verifier runs inside the kernel when a program is **loaded**, so a clean build doesn't mean the program will be accepted. `bpftool prog load` loads the program without attaching it, and prints the verifier's log if it's rejected. Add `-d` to see the log even when it's accepted.

## 2. Load it into lb

The lab from [Stage 0](stage-0.md) must be running. Unload the counter, then load `xdp_lb` in its place:

```bash
sudo nsenter --net=/run/netns/lb xdp-loader unload veth0 --all
sudo nsenter --net=/run/netns/lb xdp-loader load -m skb veth0 build/xdp_lb.bpf.o
sudo nsenter --net=/run/netns/lb xdp-loader status veth0
```

## 3. Add the VIP

`192.168.100.1`, port `0` (not parsed yet), TCP, with `vip_id` 0:

```bash
sudo bpftool map update name vip_map key hex c0 a8 64 01 00 00 06 00 value hex 00 00 00 00
sudo bpftool map dump name vip_map
```

```
[{
        "key": {
            "ip_addr": 23374016,
            "port": 0,
            "protocol": 6,
            "pad": 0
        },
        "value": {
            "vip_id": 0
        }
    }
]
```

`ip_addr` shows as `23374016` because bpftool reads the bytes `c0 a8 64 01` as a little-endian number (`0x0164a8c0`). It doesn't know the field is an IP address.

Map entries are lost when the program is unloaded, because unloading frees the map. Add the VIP again after every reload.

## 4. Send traffic and read the stats

```bash
sudo ip netns exec lb tcpdump -eni veth0 -Q in      # in a second terminal
sudo ip netns exec client curl -s 192.168.100.1
sudo bpftool map lookup name vip_stats key hex 00 00 00 00
```

One curl request should add 6 packets: the client's side of the connection, the same packets `tcpdump -Q in` shows. Use `lookup` for one ID. `dump` would print all 1024 IDs for every CPU.

**tcpdump direction:** without `-Q in`, tcpdump in lb shows each packet twice. Once arriving from client (`client MAC > lb MAC`), and once more when IPVS sends it on to a backend (`lb MAC > backend MAC`). XDP only sees the first, so always compare with `-Q in`. Capturing on `-i any` labels every packet `In` or `Out`.

## 5. Check that other traffic isn't affected

```bash
sudo ip netns exec client ping -c 3 10.10.0.2          # lb's own address: not a VIP
sudo ip netns exec client ping -c 3 192.168.100.1      # the VIP, but ICMP: doesn't match the TCP key
sudo bpftool map lookup name vip_stats key hex 00 00 00 00   # unchanged by the pings
```

Both pings work, and `vip_stats` doesn't change, because neither matches a `vip_map` key.

## 6. Break a bounds check on purpose

Stage 1's learning goal is reading verifier errors. Comment out the IPv4 bounds check in `xdp_lb.bpf.c`:

```c
/*if ((void *)(ip + 1) > data_end) {
	return XDP_PASS;
}*/
```

Run `make`, which still succeeds, then load it with `bpftool prog load` as in step 1. The verifier rejects it. The end of its log reads:

```
; key.ip_addr = ip->daddr; @ xdp_lb.bpf.c:88
9: (61) r2 = *(u32 *)(r1 +16)
invalid access to packet, off=30 size=4, R1(id=0,off=30,r=14)
R1 offset is outside of the packet
```

How to read it:
- **`; key.ip_addr = ip->daddr;`** is the C line the failing instruction came from. The program is built with `-g`, so the log can show it.
- **`off=30 size=4`**: the instruction reads 4 bytes at packet offset 30, which is `daddr` (14 bytes of Ethernet + 16).
- **`r=14`**: the verifier has only proven that 14 bytes exist, from the Ethernet check. That isn't enough, so the program is rejected.

The earlier lines show what the verifier knows after each instruction. After the Ethernet check (`if r1 > r6`), the packet pointer becomes `pkt(off=14,r=14)`. With the IPv4 check back in place, it becomes `r=34` (14 + 20), which covers bytes 30–33.

`xdp-loader` reports the same rejection only as `Permission denied(-13)`, without the log (see issue 2 below).

## Next: parse TCP and UDP ports

- The TCP/UDP header starts at `ihl * 4` bytes into the IPv4 header, not always at 20, because IPv4 headers can carry options. Check `ihl >= 5`.
- IP fragments after the first carry no TCP/UDP header. Pass them through.
- Then put the destination port in the key, and add VIPs with their real port (80 = `00 50`).

## Issues faced and fixes

Problems hit while building stage 1 on WSL2 (Ubuntu 24.04, kernel 6.18), and how each was solved.

| # | Symptom | Cause | Fix |
| --- | --- | --- | --- |
| 1 | A program with a bounds check removed builds without errors, so it looks like it passed the verifier | `make` only runs clang, which accepts any valid C, and a missing bounds check is still valid C. The verifier runs inside the kernel, only when the program is **loaded** | Load the program to verify it: `sudo bpftool prog load build/xdp_lb.bpf.o /sys/fs/bpf/xdp_lb_test`, then `sudo rm /sys/fs/bpf/xdp_lb_test` |
| 2 | `Couldn't attach XDP program on iface 'veth0': Permission denied(-13)`, even with sudo. `xdp-loader load -v` shows no reason | The verifier rejected the program. It returns `EACCES` (-13), whose standard text is "Permission denied". xdp-loader doesn't print the verifier log | Load with `sudo bpftool prog load build/xdp_lb.bpf.o /sys/fs/bpf/xdp_lb_test` to see the log, and read it from the bottom up. Here it said `invalid access to packet, off=30 size=4, R1(id=0,off=30,r=14)`: reading `ip->daddr` at bytes 30–33 when only 14 bytes (`r=14`) were proven to exist, because the IPv4 bounds check was commented out |
| 3 | tcpdump in lb shows every client packet twice, the second time with lb's own MAC as the source | **Not a bug.** Without `-Q`, tcpdump captures both directions. The second copy is lb **sending** the packet on to a backend: IPVS direct routing changes only the destination MAC (`lb MAC > backend MAC`) and leaves the IP header alone | Use `-Q in` to see only what arrives (what XDP sees) and `-Q out` for what lb sends. `tcpdump -i any` labels each packet `In` or `Out` |
