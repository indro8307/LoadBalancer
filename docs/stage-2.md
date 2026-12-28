# Stage 2: forward to one backend through a tunnel

Stage 2 runs on the lab from [Stage 0](stage-0.md) and the program from [Stage 1](stage-1.md). All commands run from the project folder.

In stage 1, `xdp_lb` only recognised and counted VIP packets, and IPVS did the forwarding. In stage 2 the XDP program forwards VIP packets itself: it wraps each one in a tunnel header and sends it to be1. be1 unwraps it and replies straight to the client (direct server return, DSR).

**Status:** Done. `curl` to the VIP returns be1's page, and the reply goes from be1 straight to the client without passing through lb. Every VIP packet goes to be1 for now: picking a backend comes in stage 3.

## The path of a request

```
client ──► lb (XDP: wrap in FOU, XDP_TX) ──► be1 (unwrap on tunl0, nginx answers)
  ▲                                            │
  └──────────── reply, straight from be1 ◄─────┘   source = VIP, so the client accepts it
```

IPVS is still configured in lb, but it no longer sees VIP traffic: the XDP program handles those packets before the kernel's stack does.

## The tunnel: FOU (IP in UDP)

The original packet is kept whole and a new IPv4 + UDP header is put in front of it:

```
before:  | Eth | IP client -> VIP | TCP | payload |

after:   | Eth | IP lb -> be1 | UDP | IP client -> VIP | TCP | payload |
                 outer (20)    (8)   inner: unchanged
```

- **Outer IP:** from lb (10.10.0.2) to be1 (10.10.0.11), protocol UDP. Routers between lb and be1 only see this header.
- **Outer UDP:** source port 5001, destination port 5000, the port be1's FOU receiver listens on. The UDP checksum is 0, which IPv4 allows ("no checksum").
- **Inner packet:** the client's packet, unchanged. be1 still sees the client's address and the VIP, so it can reply to the client directly.

The tunnel adds 28 bytes to every packet.

## What the program does

For each packet arriving on lb's `veth0`:

1. **Parse and look up**, as in stage 1. Anything that isn't for a VIP gets `XDP_PASS`.
2. **Make room:** `bpf_xdp_adjust_head(ctx, -28)` moves the start of the packet 28 bytes earlier. This invalidates **every** packet pointer, so `data` and `data_end` are read again from `ctx` and every header is bounds-checked again.
3. **Outer UDP header:** ports, length (8 + inner length), checksum 0.
4. **Outer IPv4 header:** version, `ihl`, TTL, protocol, addresses, total length (20 + 8 + inner length). The header checksum is computed with `bpf_csum_diff()` over the 20 bytes, then folded to 16 bits and inverted.
5. **Next hop:** `bpf_fib_lookup()` asks the kernel's routing table and neighbour (ARP) table which interface and MACs to use for the outer destination. If it fails, return `XDP_ABORTED`.
6. **New Ethernet header:** destination and source MAC from the lookup, EtherType IPv4. After `adjust_head` the first 14 bytes are whatever was in front of the packet, so all of it must be written.
7. **Count it** in `vip_stats` and return `XDP_TX`, which sends the packet back out of the interface it came in on.

### bpf_fib_lookup

The lookup needs:
- **Forwarding enabled** on lb. [mini-lab.sh](../scripts/mini-lab.sh) sets `net.ipv4.ip_forward=1`. Without it, the lookup returns `FWD_DISABLED`.
- **An ARP entry for the next hop.** The lookup only **reads** the neighbour table and never sends an ARP request. lb's own stack never sends anything to be1, so nothing fills the entry in. mini-lab.sh adds a permanent one (issue 5).

Return codes worth knowing:

| rc | Name | Meaning |
| --- | --- | --- |
| 0 | `SUCCESS` | `ifindex`, `smac` and `dmac` are filled in |
| 2 | `UNREACHABLE` | No route |
| 5 | `FWD_DISABLED` | `ip_forward` is off |
| 7 | `NO_NEIGH` | Route found, but no usable ARP entry for the next hop |
| 8 | `FRAG_NEEDED` | The `tot_len` given is bigger than the egress MTU. `mtu_result` holds the MTU |

Some fields of `struct bpf_fib_lookup` are unions, and the kernel overwrites them with its results: `tot_len` becomes `mtu_result`, `tos` becomes `rt_metric`, `ifindex` becomes the egress interface, and `smac` overwrites `mark`.

## On the backends: unwrapping the tunnel

[mini-lab.sh](../scripts/mini-lab.sh) sets this up on all three backends, so be2 and be3 are ready for stage 3.

| Setting | Command (be1) | Why |
| --- | --- | --- |
| Kernel modules | `modprobe fou`, `modprobe ipip` | FOU and IPIP decapsulation. Modules are kernel-wide: loading them once, from the root namespace, covers every namespace |
| FOU receive port | `ip fou add port 5000 ipproto 4` | Opens UDP port 5000 in the kernel. A packet arriving there has its UDP header removed, and the rest is handed to protocol 4, IPIP |
| Tunnel interface | `ip link set tunl0 up` | Loading `ipip` creates `tunl0` in every namespace. It accepts IPIP from any sender, strips the outer IP header, and the inner packet arrives on `tunl0` |
| VIP on `lo` | `ip addr add 192.168.100.1/32 dev lo` (from stage 0) | The inner packet is addressed to the VIP. be1 must own it to accept the packet, and it becomes the source address of the reply |
| ARP for the VIP | `arp_ignore=1`, `arp_announce=2` (from stage 0) | Only lb may answer ARP for the VIP |
| Reverse-path filter | `rp_filter=0` on `all` and `tunl0` | The inner packet comes from the client but arrives on `tunl0`, while the route back to the client is through `veth0`. Strict rp_filter drops packets that arrive on the "wrong" interface. The kernel uses the higher of `all` and the interface's own value, so both must be 0 |

What happens to a request in be1:

```
veth0:  UDP 10.10.0.2:5001 -> 10.10.0.11:5000      FOU socket strips UDP, hands to IPIP
tunl0:  TCP 10.10.0.10:x   -> 192.168.100.1:80     IPIP strips the outer IP; VIP is on lo, so it's local
nginx answers
veth0:  TCP 192.168.100.1:80 -> 10.10.0.10:x       reply routed straight to the client
```

## 1. Build it and run the verifier

```bash
make
sudo bpftool prog load build/xdp_lb.bpf.o /sys/fs/bpf/xdp_lb_test
sudo rm /sys/fs/bpf/xdp_lb_test
```

## 2. Create the lab and check the backends

```bash
./scripts/mini-lab-cleanup.sh       # if an older lab exists
./scripts/mini-lab.sh
sudo ip netns exec be1 ip fou show              # port 5000 ipproto 4
sudo ip -n be1 link show tunl0                  # state UP
sudo ip netns exec be1 sysctl net.ipv4.conf.all.rp_filter net.ipv4.conf.tunl0.rp_filter   # both 0
sudo ip -n lb neigh show 10.10.0.11             # PERMANENT
```

## 3. Load it into lb with ip link

`xdp-loader` can't attach this program (issue 1), so attach it with `ip link`:

```bash
sudo ip -n lb link set dev veth0 xdpgeneric obj build/xdp_lb.bpf.o sec xdp
sudo ip -n lb link show veth0                                            # shows "prog/xdp id ..."
```

To detach it: `sudo ip -n lb link set dev veth0 xdpgeneric off`. `xdp-loader unload` only removes what xdp-loader attached.

Then add the TCP VIP, as in [stage 1, step 3](stage-1.md#3-add-the-vips):

```bash
sudo bpftool map update name vip_map key hex c0 a8 64 01 00 50 06 00 value hex 00 00 00 00
```

## 4. Test it end to end

```bash
sudo ip netns exec be1 tcpdump -eni veth0 -vv              # terminal 1: be1's wire
sudo ip netns exec be1 tcpdump -ni tunl0                   # terminal 2: the unwrapped packets
sudo ip netns exec client curl -s -m 3 192.168.100.1       # terminal 3
```

curl prints **be1's page**, every time: there's only one backend in this stage.

In terminal 1, check:
- **Incoming:** UDP `10.10.0.2.5001 > 10.10.0.11.5000`, with `-vv` showing the client's TCP packet inside, from lb's MAC to be1's MAC.
- **Outgoing (DSR):** TCP `192.168.100.1.80 > 10.10.0.10.x`, from **be1's MAC to the client's MAC**. The reply goes straight to the client, not back through lb.

Terminal 2 shows the client's packets after unwrapping: `10.10.0.10.x > 192.168.100.1.80`, arriving on `tunl0`.

To confirm the reply skips lb, capture on lb's host side while running curl. It shows the client's packets going in and the tunnelled packets coming out, but no replies from the VIP:

```bash
sudo tcpdump -eni veth-lb
```

`vip_stats` counts the client's packets for `vip_id` 0: `sudo bpftool map lookup name vip_stats key hex 00 00 00 00`.

## Known limitations

- **One backend.** Every VIP packet goes to be1 (`BE1_IP` and `BE1_PORT` are hard-coded). Stage 3 adds backend selection.
- **MTU.** The tunnel adds 28 bytes. A full-size 1500-byte packet from the client becomes 1528 bytes, more than the 1500 MTU, and `bpf_fib_lookup` returns `FRAG_NEEDED`, so the program drops it. Small requests like the curl test are fine. Real deployments raise the MTU between the load balancer and the backends, or lower the client-side MSS.
- **ARP.** The ARP entry for be1 is static, and a failed FIB lookup drops the packet instead of letting the kernel resolve it.

## Debugging an XDP program

### tcpdump in lb doesn't see VIP packets

In generic mode, XDP runs **before** the point where tcpdump captures incoming packets. tcpdump only sees packets the program returns `XDP_PASS` for. `XDP_TX` hands the packet straight to the driver, so the packet the program sends out isn't captured either. To see what the program sends, capture after lb: on the host side `veth-lb`, or in be1.

### bpf_printk

The program prints a line with `bpf_printk()` before every `return`, saying what it did and why. A dump of every `bpf_fib_lookup` field after the lookup is there too, commented out: uncomment it when the lookup misbehaves. Read the output with:

```bash
sudo bpftool prog tracelog                     # or: sudo cat /sys/kernel/tracing/trace_pipe
sudo bpftool prog tracelog | grep -v PASS      # hide the non-VIP traffic
```

`bpf_printk` is slow. It is for debugging only and must come out before any performance tests.

### XDP_ABORTED events

Every `XDP_ABORTED` also fires the `xdp:xdp_exception` trace event:

```bash
sudo bash -c 'echo 1 > /sys/kernel/tracing/events/xdp/xdp_exception/enable; cat /sys/kernel/tracing/trace_pipe'
sudo bash -c 'echo 0 > /sys/kernel/tracing/events/xdp/xdp_exception/enable'     # turn it off again
```

### xdpdump

`xdpdump` (from xdp-tools) captures packets as the program sees them on entry and on exit, whatever the program returns:

```bash
sudo nsenter --net=/run/netns/lb xdpdump -i veth0 --rx-capture entry,exit                        # print to the terminal, with the action
sudo nsenter --net=/run/netns/lb xdpdump -i veth0 --rx-capture entry,exit --use-pcap -w lb_xdp.pcap   # save for Wireshark
```

Use `--use-pcap` when writing a file (issue 3). A classic pcap file can't record the XDP action or entry/exit for each packet: they come in pairs, entry first.

## Next: stage 3

Many backends: pick one per connection with Maglev consistent hashing, instead of always sending to be1.

## Issues faced and fixes

Problems hit while building stage 2 on WSL2 (Ubuntu 24.04, kernel 6.18, xdp-tools 1.4.2), and how each was solved.

| # | Symptom | Cause | Fix |
| --- | --- | --- | --- |
| 1 | `xdp-loader load` fails with `Couldn't attach XDP program on iface 'veth0': Invalid argument(-22)`, but `bpftool prog load` passes the verifier | Most likely the libxdp dispatcher. xdp-loader attaches a dispatcher and loads the program as an extension (`freplace`) of one of its stub functions. Since kernel 6.13, an extension that changes packet data (`bpf_xdp_adjust_head`) can't replace a function that doesn't. xdp-tools 1.4.2 is older than that kernel change. Stage 1 attached fine because it only read packets | Attach without the dispatcher: `sudo ip -n lb link set dev veth0 xdpgeneric obj build/xdp_lb.bpf.o sec xdp`. Detach with `... xdpgeneric off` |
| 2 | VIP packets reach `veth-lb`, but tcpdump inside lb doesn't show them | **Not a bug.** Generic XDP runs before tcpdump's capture point. Packets the program returns `XDP_TX`, `XDP_DROP` or `XDP_ABORTED` for never reach it | Capture on `veth-lb` or in be1, and use `bpf_printk` / `bpftool prog tracelog` or `xdpdump` to see what the program did |
| 3 | Wireshark can't open the file written by `xdpdump -w`: `pcapng: packet block queue option length 0 is not 4` | xdpdump 1.4.2 writes the pcapng queue option with length 0. Recent Wireshark versions reject it | Write classic pcap instead: `xdpdump ... --use-pcap -w lb_xdp.pcap` |
| 4 | Trace shows `ABORTED, fib_lookup rc 8` (`FRAG_NEEDED`) for a 60-byte SYN | The outer length was computed as `bpf_ntohs(inner->tot_len + 8)`: the 8 was added to the **network-order** value before converting. For a 60-byte packet that gave 2108, and the outer `tot_len` became 2128, more than the 1500 MTU | Convert first, then add: `inner_len = bpf_ntohs(inner->tot_len)`, then `outer_len = sizeof(struct iphdr) + sizeof(struct udphdr) + inner_len`, converted back with `bpf_htons()` when written. Byte order rule: do arithmetic only on host-order values |
| 5 | Trace shows `ABORTED, fib_lookup rc 7` (`NO_NEIGH`) | `bpf_fib_lookup` only reads the neighbour table and never sends ARP. lb's own stack doesn't send to be1, so lb had no ARP entry for it | Permanent ARP entry, added in [mini-lab.sh](../scripts/mini-lab.sh): `ip -n lb neigh replace 10.10.0.11 lladdr <be1 MAC> dev veth0 nud permanent` |
| 6 | `ip netns exec be1 ip fou add port 5000 ipproto 4` fails with `RTNETLINK answers: No such file or directory` / `Error talking to the kernel` | `ip fou` talks to the `fou` module over generic netlink. The module wasn't loaded, so the kernel didn't know the "fou" family and returned `ENOENT` | `sudo modprobe fou` and `sudo modprobe ipip` before the `ip fou` and `tunl0` commands, now in [mini-lab.sh](../scripts/mini-lab.sh). If `modprobe` fails, check the kernel config: `zcat /proc/config.gz \| grep -E 'CONFIG_NET_FOU\|CONFIG_NET_IPIP'` |
