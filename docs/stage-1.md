# Stage 1: parse packets and recognise VIP traffic

Stage 1 runs on the lab from [Stage 0](stage-0.md): build it and create the lab there first. All commands run from the project folder.

Stage 1 starts our own load balancer, [bpf/xdp_lb.bpf.c](../bpf/xdp_lb.bpf.c). It doesn't balance anything yet. It reads each packet's headers, decides whether the packet is for a VIP, and counts VIP packets. Every packet still gets `XDP_PASS`, so IPVS keeps doing the actual load balancing in the lab.

**Status:** Ethernet, IPv4, TCP and UDP are parsed. VIPs are matched on destination IP, destination port and protocol, and counted per VIP. Tested with TCP (HTTP on port 80) and UDP (port 5000).

## What the program does

For each packet arriving on lb's `veth0`:

1. **Ethernet:** check the 14-byte header is inside the packet. If the EtherType isn't IPv4 (ARP, IPv6, ...), return `XDP_PASS`.
2. **IPv4:** check the 20-byte fixed header is inside the packet. Work out the real header length from `ihl` (`ihl * 4`, 20 to 60 bytes with options). If it's below 20, the header is malformed: return `XDP_PASS`.
3. **Fragments:** if the packet is any IP fragment (the "more fragments" flag is set or the fragment offset isn't 0), return `XDP_PASS`.
4. **TCP/UDP:** the header starts `ihl * 4` bytes into the IPv4 header, not always at 20. Check it's inside the packet and read the destination port. Other protocols (ICMP, ...) have no port and use port 0.
5. **Look up the key** `{destination IP, destination port, protocol}` in `vip_map`. Not found means not a VIP, so return `XDP_PASS`.
6. **Count it:** add the packet to `vip_stats` at the VIP's ID, then return `XDP_PASS`.


## The maps

```
vip_map    HASH          {ip, port, proto, pad}  ->  {vip_id}
vip_stats  PERCPU_ARRAY  vip_id                  ->  {packets, bytes}
```

| Map | Type | Holds | Written by |
| --- | --- | --- | --- |
| `vip_map` | Hash | Which `{IP, port, protocol}` combinations are VIPs, and each one's ID | You, with `bpftool` (later: the Go control plane) |
| `vip_stats` | Per-CPU array | Packets and bytes per VIP, indexed by `vip_id` | The XDP program |

Both maps are sized by `MAX_VIPS` (1024), so every `vip_id` is a valid index into `vip_stats`.

## Key layout and byte order

The key is 8 bytes. Every byte counts, because a hash map compares the whole key, padding included. The program zeroes the key with `memset` before filling it in, because the compiler doesn't have to initialise padding.

| Field | Size | Byte order | TCP VIP: 192.168.100.1:80 | UDP VIP: 192.168.100.1:5000 |
| --- | --- | --- | --- | --- |
| `ip_addr` | 4 | network (as on the wire) | `c0 a8 64 01` | `c0 a8 64 01` |
| `port` | 2 | network | `00 50` (80) | `13 88` (5000) |
| `protocol` | 1 | – | `06` (TCP) | `11` (UDP, 17) |
| `pad` | 1 | – | `00` | `00` |

The value, `vip_id`, is a different case:

| | Byte order | Why | Example |
| --- | --- | --- | --- |
| **Key fields** (IP, port) | **network** | Copied straight from the packet, so they need no conversion | port 80 = `00 50` |
| **Value** (`vip_id`) | **host** (little-endian on x86) | A number you choose, never on the wire | ID 1 = `01 00 00 00` |

Getting either one backwards gives no error. The VIP just silently doesn't match, or isn't counted (see issues 4 and 5 below).

To turn numbers into key bytes:

```bash
printf '%02x ' 192 168 100 1; echo                        # IP:   c0 a8 64 01
printf '%02x %02x\n' $((5000 >> 8)) $((5000 & 255))       # port: 13 88
```

## 1. Build it and run the verifier

```bash
make
sudo bpftool prog load build/xdp_lb.bpf.o /sys/fs/bpf/xdp_lb_test    # loads it, so the verifier runs
sudo rm /sys/fs/bpf/xdp_lb_test                                      # remove the test pin
```

`make` only compiles. The verifier runs inside the kernel when a program is **loaded**, so a clean build doesn't mean the program will be accepted. `bpftool prog load` loads the program without attaching it, and prints the verifier's log if it's rejected. Add `-d` to see the log even when it's accepted.

## 2. Load it into lb

The lab from [Stage 0](stage-0.md) must be running. It now has two IPVS services, TCP port 80 and UDP port 5000, both round robin with direct routing to be1–be3:

```bash
sudo ip netns exec lb ipvsadm -Ln
```

Unload the counter, then load `xdp_lb` in its place:

```bash
sudo nsenter --net=/run/netns/lb xdp-loader unload veth0 --all
sudo nsenter --net=/run/netns/lb xdp-loader load -m skb veth0 build/xdp_lb.bpf.o
sudo nsenter --net=/run/netns/lb xdp-loader status veth0
```

## 3. Add the VIPs

One TCP VIP (port 80, `vip_id` 0) and one UDP VIP (port 5000, `vip_id` 1), so each has its own counters:

```bash
sudo bpftool map update name vip_map key hex c0 a8 64 01 00 50 06 00 value hex 00 00 00 00
sudo bpftool map update name vip_map key hex c0 a8 64 01 13 88 11 00 value hex 01 00 00 00
sudo bpftool map dump name vip_map
```

```
[{
        "key": {
            "ip_addr": 23374016,
            "port": 20480,
            "protocol": 6,
            "pad": 0
        },
        "value": {
            "vip_id": 0
        }
    },{
        "key": {
            "ip_addr": 23374016,
            "port": 34835,
            "protocol": 17,
            "pad": 0
        },
        "value": {
            "vip_id": 1
        }
    }
]
```

The IP and ports look wrong, but they're right. bpftool reads every field as a little-endian number, because it doesn't know they hold network-order bytes:
- `ip_addr`: bytes `c0 a8 64 01` are read as `0x0164a8c0` = `23374016`.
- TCP `port`: bytes `00 50` are read as `0x5000` = `20480`, not 80.
- UDP `port`: bytes `13 88` are read as `0x8813` = `34835`, not 5000.

**If the dump says `"port": 80`, the key is wrong** (bytes `50 00`), and port 80 traffic won't match. To see the raw key bytes instead:

```bash
sudo bpftool -j map dump name vip_map | jq '.[].key'
```

`vip_id` is in host byte order, so bpftool shows it correctly.

Map entries are lost when the program is unloaded, because unloading frees the map. Add the VIPs again after every reload.

## 4. Test with TCP

```bash
sudo ip netns exec lb tcpdump -eni veth0 -Q in      # in a second terminal
sudo ip netns exec client curl -s 192.168.100.1
sudo bpftool map lookup name vip_stats key hex 00 00 00 00
```

One curl request should add 6 packets: the client's side of the connection, the same packets `tcpdump -Q in` shows. Use `lookup` for one ID. `dump` would print all 1024 IDs for every CPU.

**tcpdump direction:** without `-Q in`, tcpdump in lb shows each packet twice. Once arriving from client (`client MAC > lb MAC`), and once more when IPVS sends it on to a backend (`lb MAC > backend MAC`). XDP only sees the first, so always compare with `-Q in`. Capturing on `-i any` labels every packet `In` or `Out`.

## 5. Test with UDP

```bash
echo hello | sudo ip netns exec client nc -u -w1 192.168.100.1 5000
sudo bpftool map lookup name vip_stats key hex 01 00 00 00
```

- `-u` sends UDP, and `-w1` makes `nc` give up after 1 second, because UDP has no connection to close.
- Without `nc`: `sudo ip netns exec client bash -c 'echo hello > /dev/udp/192.168.100.1/5000'`.
- One datagram adds 1 packet of 48 bytes to `vip_id` 1: 14 Ethernet + 20 IPv4 + 8 UDP + 6 bytes of `hello\n`.

**ICMP "port unreachable" is expected.** Nothing listens on UDP 5000 in the backends, so the backend IPVS picked answers with an ICMP "port unreachable", sent straight to the client from the VIP. In client, `tcpdump -eni veth0 icmp` shows it, and the source MAC tells you which backend sent it.

**How IPVS balances UDP:** there are no connections, so IPVS treats packets with the same source IP and source port as one "connection" for 5 minutes and keeps them on one backend. Each `nc` run uses a new source port, so successive runs rotate through be1, be2 and be3:

```bash
for i in 1 2 3; do echo hello | sudo ip netns exec client nc -u -w1 192.168.100.1 5000; done
sudo ip netns exec lb ipvsadm -Ln --stats      # InPkts goes up on each backend
sudo ip netns exec lb ipvsadm -Lnc             # IPVS's connection entries, UDP ones included
```

## 6. Check that other traffic isn't affected

```bash
sudo ip netns exec client ping -c 3 10.10.0.2             # lb's own address: not a VIP
sudo ip netns exec client ping -c 3 192.168.100.1         # the VIP, but ICMP: no VIP has protocol ICMP
sudo ip netns exec client curl -s 192.168.100.1:8080      # the VIP, but port 8080: not a VIP (the request fails, as expected)
sudo bpftool map lookup name vip_stats key hex 00 00 00 00   # unchanged by all three
```

The pings work, and `vip_stats` doesn't change, because none of these packets matches a `vip_map` key.


## Which CPU counts a packet

`vip_stats` is per-CPU, and in the lab one connection's packets are often counted on two CPUs. That's a property of the veth lab, not of XDP:

- **On a physical NIC**, RSS (receive side scaling) hashes each packet's addresses and ports and picks a receive queue. Each queue is served by one CPU, so every packet of a flow is processed on the same CPU. DPDK works the same way.
- **On veth there's no RSS.** A packet is processed on the CPU of whoever sent it. The client's SYN, request and FIN come from curl, on curl's CPU. Its pure ACKs are sent by the kernel in reaction to the backend's replies, on the CPU where nginx sent them. So one curl request splits 4 / 2 between two CPUs, even with curl pinned using `taskset`.

To see all 6 packets on one CPU, pin nginx as well as curl:

```bash
for p in $(pgrep nginx); do sudo taskset -pc 2 $p; done
sudo ip netns exec client taskset -c 2 curl -s 192.168.100.1
```

For counters this doesn't matter, because the per-CPU values are summed when read. It will matter for connection tracking in stage 4: per-CPU connection state is only safe when "same flow, same CPU" is guaranteed, which veth doesn't give.

## Next: stage 2

Forward VIP packets to one backend through a tunnel, instead of passing them to IPVS.

## Issues faced and fixes

Problems hit while building stage 1 on WSL2 (Ubuntu 24.04, kernel 6.18), and how each was solved.

| # | Symptom | Cause | Fix |
| --- | --- | --- | --- |
| 1 | A program with a bounds check removed builds without errors, so it looks like it passed the verifier | `make` only runs clang, which accepts any valid C, and a missing bounds check is still valid C. The verifier runs inside the kernel, only when the program is **loaded** | Load the program to verify it: `sudo bpftool prog load build/xdp_lb.bpf.o /sys/fs/bpf/xdp_lb_test`, then `sudo rm /sys/fs/bpf/xdp_lb_test` |
| 2 | `Couldn't attach XDP program on iface 'veth0': Permission denied(-13)`, even with sudo. `xdp-loader load -v` shows no reason | The verifier rejected the program. It returns `EACCES` (-13), whose standard text is "Permission denied". xdp-loader doesn't print the verifier log | Load with `sudo bpftool prog load build/xdp_lb.bpf.o /sys/fs/bpf/xdp_lb_test` to see the log, and read it from the bottom up. Here it said `invalid access to packet, off=30 size=4, R1(id=0,off=30,r=14)`: reading `ip->daddr` at bytes 30–33 when only 14 bytes (`r=14`) were proven to exist, because the IPv4 bounds check was commented out |
| 3 | tcpdump in lb shows every client packet twice, the second time with lb's own MAC as the source | **Not a bug.** Without `-Q`, tcpdump captures both directions. The second copy is lb **sending** the packet on to a backend: IPVS direct routing changes only the destination MAC (`lb MAC > backend MAC`) and leaves the IP header alone | Use `-Q in` to see only what arrives (what XDP sees) and `-Q out` for what lb sends. `tcpdump -i any` labels each packet `In` or `Out` |
| 4 | `bpftool map dump name vip_map` shows `"port": 80`, but port 80 traffic isn't counted | The port was entered as `50 00`. Key fields are in **network** byte order, so 80 (`0x0050`) is `00 50`. bpftool decodes the field as little-endian, so the wrong bytes `50 00` display as 80, and the right bytes `00 50` display as 20480 | Use `00 50`. Check the raw bytes with `sudo bpftool -j map dump name vip_map \| jq '.[].key'`, and delete the wrong entry with `bpftool map delete` |
| 5 | A VIP is in `vip_map`, but `vip_stats` for its ID stays at 0 | The value was entered as `00 00 00 01`. `vip_id` is in **host** byte order (little-endian on x86), so those bytes mean 16 777 216, past `MAX_VIPS`. The `vip_stats` lookup returns NULL and the packet isn't counted | Use `01 00 00 00` for ID 1. `bpftool map dump name vip_map` shows the `vip_id` as bpftool reads it |
| 6 | One connection's packets are counted on two CPUs, even with curl pinned to one CPU using `taskset` | **Not a bug.** veth has no RSS, so each packet is processed on the CPU of whoever sent it. The client's pure ACKs are sent by the kernel in reaction to nginx's replies, on nginx's CPU, not curl's | Pin nginx too: `for p in $(pgrep nginx); do sudo taskset -pc 2 $p; done`. See [Which CPU counts a packet](#which-cpu-counts-a-packet) |
| 7 | UDP to `192.168.100.1:5000` gets an ICMP "udp port 5000 unreachable" from lb | IPVS had only a TCP service. The UDP packet matched nothing, so lb's own stack received it (the VIP is on lb's `lo`). Nothing on lb listens on UDP 5000, so the kernel replied "port unreachable" | Added a UDP service to [mini-lab.sh](../scripts/mini-lab.sh): `ipvsadm -A -u 192.168.100.1:5000 -s rr` and `ipvsadm -a -u ... -g` for each backend. The backends now answer "port unreachable" instead, because nothing listens there either, which is expected |
| 8 | tcpdump showed the UDP packet on all three backends, even though IPVS had no UDP service yet | Most likely **flooding by the bridge**, not forwarding: when br0 has forgotten lb's MAC (entries expire after 300 s), it sends the frame out of every port. The backends' kernels drop it, because the destination MAC is lb's | Check with `sudo ip netns exec be1 tcpdump -eni veth0 udp`: a flooded copy has **lb's** MAC as its destination. A packet that IPVS really forwarded has the backend's own MAC |
