# XDP Load Balancer

A small, fast Layer 4 load balancer built with eBPF and XDP, written as a learning project.

## What it does

Many servers can sit behind one public address, called a **virtual IP (VIP)**. Something has to decide which server answers each new connection. That is a load balancer's job.

This one runs as a tiny program inside the Linux kernel, attached to the network card at the **XDP** hook. It handles each packet before the rest of the kernel's networking code runs, which makes it very fast.

For each packet sent to the VIP, it:

1. **Picks a healthy backend server**, using consistent hashing so that adding or removing a server moves as few connections as possible.
2. **Wraps the packet in a tunnel** (IP-in-UDP, called FOU) and sends it to that backend without changing the original packet.
3. **Steps out of the way.** The backend replies directly to the client (*direct server return*), so the load balancer only handles the small incoming side of the traffic.

## Project milestones

| Milestone | What gets built | Status |
| --- | --- | --- |
| 0 | Lab of virtual machines (network namespaces), toolchain, IPVS load balancer as the baseline, first XDP program (packet counter) | Done |
| 1 | Parse packets and recognise VIP traffic | |
| 2 | Forward to one backend through a tunnel | |
| 3 | Many backends with consistent hashing | |
| 4 | Connection tracking | |
| 5 | Control plane in Go (health checks, live table updates, Kubernetes) | |
| 6 | Benchmarks against IPVS and DPDK | |
| 7 | Deployment on Azure Kubernetes Service, GTP-U (5G) mode | |
| 8 | Write-up | |

## Prerequisites

### Operating system

- **Linux** with kernel **5.15 or newer**, built with BTF (check: `ls /sys/kernel/btf/vmlinux`).
- Tested on **Ubuntu 24.04**.
- **On Windows:** use **WSL2** with Ubuntu 24.04. Its kernel supports everything stages 0–5 need. Keep the repo inside the Linux filesystem (for example `~/xdp-lb`), not under `/mnt/c`, so builds are fast.

You need `sudo` rights: loading XDP programs and creating network namespaces require root.

### Packages

```bash
sudo apt-get update
sudo apt-get install -y \
  clang llvm libbpf-dev libelf-dev zlib1g-dev pkg-config make gcc \
  xdp-tools ipvsadm nginx tcpdump iperf3 jq curl iproute2
```

| Package | Why it's needed |
| --- | --- |
| `clang`, `llvm` | Compile C into BPF bytecode (`clang -target bpf`) and inspect it |
| `libbpf-dev` | Headers for BPF programs (`bpf_helpers.h`) and the library that loads them |
| `libelf-dev`, `zlib1g-dev`, `pkg-config`, `make`, `gcc` | Build dependencies for libbpf-based programs |
| `xdp-tools` | `xdp-loader`, `xdp-monitor` and `xdpdump` for attaching and debugging XDP programs |
| `ipvsadm` | Configures IPVS, the kernel's built-in load balancer, which we use as a baseline |
| `nginx` | Web server running on each backend |
| `tcpdump`, `jq` | Check packet counts and read `bpftool`'s JSON output |
| `iperf3` | Long-running test connections and throughput tests |
| `iproute2` | The `ip` command: namespaces, veth pairs, bridges, attaching XDP |

The nginx package starts a system-wide service you don't need: the lab runs its own nginx inside each backend. Turn it off:

```bash
sudo systemctl disable --now nginx
```

### bpftool

`bpftool` inspects BPF programs and maps and generates `vmlinux.h`. Ubuntu doesn't package it separately, so install the official release binary:

```bash
BPFTOOL_VERSION=v7.8.1
ARCH=amd64   # or arm64
curl -fsSLO https://github.com/libbpf/bpftool/releases/download/${BPFTOOL_VERSION}/bpftool-${BPFTOOL_VERSION}-${ARCH}.tar.gz
tar -xzf bpftool-${BPFTOOL_VERSION}-${ARCH}.tar.gz
sudo install -m 0755 bpftool /usr/local/sbin/bpftool
```

### Kernel headers: not needed

BPF programs here include `vmlinux.h`, a header containing every type in the running kernel, generated from its BTF:

```bash
bpftool btf dump file /sys/kernel/btf/vmlinux format c > vmlinux.h
```

So you don't need a `linux-headers` package (WSL kernels don't have one anyway).

### Check your setup

```bash
clang --version                                   # 14 or newer
bpftool version
ls -l /sys/kernel/btf/vmlinux                     # BTF is available
sudo bpftool feature probe | grep -E 'xdp|percpu_array'
for m in ip_vs ip_vs_rr bridge veth ipip fou; do sudo modprobe $m && echo "$m ok"; done
```

Every module should print `ok`. If `ip_vs` or `fou` fails, your kernel was built without them. Use a stock Ubuntu kernel or a recent WSL2 kernel (`wsl --update`).

## Build

Run these from the project folder. Output goes to `build/`, which git ignores.

```bash
make          # generates build/vmlinux.h, then compiles bpf/counter.bpf.c into build/counter.bpf.o
make clean    # deletes build/
```


## Stage 0: IPVS load balancer lab and XDP packet counter

Stage 0 builds the test network that every later stage uses, and runs a working Layer 4 load balancer on it. That load balancer is **IPVS**, the one built into the Linux kernel. Later stages replace it with our own XDP program, and IPVS stays as the baseline to compare against.

It also loads the first XDP program, [bpf/counter.bpf.c](bpf/counter.bpf.c), on the load balancer. It counts every packet arriving there, grouped by protocol, and always returns `XDP_PASS`, so traffic flows normally while it counts.

### The lab

[scripts/mini-lab.sh](scripts/mini-lab.sh) creates five **network namespaces**. Each one has its own interfaces, addresses and routes, so it behaves like a separate machine. They all plug into one Linux bridge, `br0`, which acts as a network switch.

```
                          br0 (bridge, root namespace)
         ┌───────────┬───────────┼───────────┬────────────┐
      veth-lb    veth-be1    veth-be2    veth-be3   veth-client   (bridge side)
         │           │           │           │            │
       veth0       veth0       veth0       veth0        veth0     (namespace side)
         lb         be1         be2         be3        client
     10.10.0.2   10.10.0.11  10.10.0.12  10.10.0.13   10.10.0.10
    VIP on lo    VIP on lo   VIP on lo   VIP on lo
    IPVS + XDP     nginx       nginx       nginx
```

| Namespace | Address | Role |
| --- | --- | --- |
| `client` | 10.10.0.10 | Sends requests to the VIP, `192.168.100.1`. A route sends VIP traffic to lb |
| `lb` | 10.10.0.2 | IPVS load balancer, round robin, direct routing. The XDP counter runs here |
| `be1`, `be2`, `be3` | 10.10.0.11–13 | nginx backends. Each replies with its own name |

Each backend's nginx config is in [nginx-conf/](nginx-conf/). Each one has its own PID file and logs, because all namespaces share one filesystem.

### How a request travels (direct server return)

IPVS runs in **direct routing** mode (`ipvsadm -g`), the kernel's version of direct server return:

1. `client` sends a TCP packet to the VIP. Its route says "VIP via 10.10.0.2", so the packet goes to lb.
2. lb has the VIP on `lo`, so the packet is delivered locally, and IPVS picks a backend for the new connection.
3. IPVS changes only the destination **MAC address** to the backend's and sends the packet back out. The IP header still says "to the VIP". This only works because lb and the backends share one network segment.
4. The backend also has the VIP on `lo`, so it accepts the packet. nginx answers.
5. The backend replies **straight to the client** with the VIP as the source address. lb never sees the reply.

Now four machines own the VIP, so only lb may answer ARP for it. Otherwise a backend could take traffic meant for lb. The backends set `arp_ignore=1` (don't answer ARP for addresses that aren't on the receiving interface) and `arp_announce=2` (never use the VIP as the source of ARP requests).

### 1. Build the counter

```bash
make
```

### 2. Mount the BPF filesystem (WSL only)

`xdp-loader` pins its programs in `/sys/fs/bpf`. Ubuntu mounts it at boot, but WSL doesn't:

```bash
mount | grep bpf || sudo mount -t bpf bpf /sys/fs/bpf
```

To mount it automatically after every WSL restart:

```bash
echo 'bpf /sys/fs/bpf bpf defaults 0 0' | sudo tee -a /etc/fstab
```

### 3. Create the lab

```bash
./scripts/mini-lab.sh          # calls sudo itself
```

It creates the bridge, the namespaces and the veth pairs, then sets up the addresses, the client's VIP route, the IPVS service and the backends, and starts the three nginx servers. The comments in the script explain each step.

Check it:

```bash
ip netns list                                       # lb, be1, be2, be3, client
sudo ip netns exec lb ip -br addr                   # veth0 10.10.0.2/24, VIP on lo
sudo ip netns exec lb ipvsadm -Ln                   # VIP:80 -> three backends, "Route"
```

If `ipvsadm` says it can't initialize IPVS, load the modules once with `sudo modprobe ip_vs ip_vs_rr`.

### 4. Send requests through the load balancer

```bash
for i in 1 2 3 4 5 6; do sudo ip netns exec client curl -s 192.168.100.1; done
```

```
Hello from be1 (server address 192.168.100.1)
Hello from be2 (server address 192.168.100.1)
Hello from be3 (server address 192.168.100.1)
Hello from be1 (server address 192.168.100.1)
...
```

Round robin sends each new connection to the next backend. Every reply shows the VIP as the server address, so the backends answered on the VIP themselves, which is direct server return.

See how IPVS spread the connections:

```bash
sudo ip netns exec lb ipvsadm -Ln --stats
```

### 5. Load the XDP counter into lb

```bash
sudo nsenter --net=/run/netns/lb xdp-loader load -m skb veth0 build/counter.bpf.o
sudo nsenter --net=/run/netns/lb xdp-loader status veth0
```

```
Interface        Prio  Program name      Mode     ID   Tag               Chain actions
--------------------------------------------------------------------------------------
veth0                  xdp_dispatcher    skb      73   d34ac34c6f15cf6a
 =>              50     xdp_count                 82   8dcff780246d9f0b  XDP_PASS
```

- **`nsenter --net`, not `ip netns exec`:** `ip netns exec` remounts `/sys`, which hides `/sys/fs/bpf`, and xdp-loader needs it. `nsenter --net` switches only the network namespace.
- **The dispatcher:** an interface can hold only one XDP program, so libxdp attaches a small dispatcher and chains `xdp_count` behind it. That lets several programs share one interface later.
- **`-m skb`** is generic mode. It runs after the kernel has built its packet structure (`sk_buff`). It's slower than native mode, but it works on any interface, which makes it good for testing.

### 6. Read the counters and compare with tcpdump

XDP sees only packets **arriving** at lb's `veth0`. In this lab that means client→VIP packets and broadcasts such as ARP. The backends' replies go straight to the client, so XDP never counts them.

Start tcpdump in lb, also limited to incoming packets, then send a request:

```bash
sudo ip netns exec lb tcpdump -ni veth0 -Q in        # in a second terminal
sudo ip netns exec client curl -s 192.168.100.1
sudo bpftool map dump name proto_stats
```

BPF maps don't belong to a network namespace, so read the map from the root namespace.

The map is a **per-CPU array**: each CPU keeps its own counters, so you see one value per CPU for every key. Add them up for the total.

```json
[{
        "key": 4,
        "values": [{
                "cpu": 4,
                "value": {
                    "packets": 2,
                    "bytes": 132
                }
            },{
                "cpu": 7,
                "value": {
                    "packets": 4,
                    "bytes": 348
                }
            }, ...
```

How to read it:
- **`"key": 4`** is entry 4 of `enum proto_bucket` in the program: TCP. The keys are `0` other, `1` ARP, `2` IPv6, `3` ICMP, `4` TCP, `5` UDP, `6` other IPv4.
- **`values`** holds one entry per CPU. Here one curl request made 6 TCP packets (480 bytes) arrive at lb: SYN, ACK, the GET request, two more ACKs and a FIN. That's exactly what `tcpdump -Q in` shows in lb.


### 7. Clean up

```bash
./scripts/mini-lab-cleanup.sh
```

It unloads the XDP programs, stops the three nginx servers, and deletes the veth pairs, the namespaces and the bridge. The IPVS rules, VIP addresses and sysctls belong to the namespaces, so they go with them. See the comments in the script for details.

Run the cleanup before running `mini-lab.sh` again. Otherwise the script stops at the first command, because `br0` already exists.

## Issues faced and fixes

Problems hit while building stage 0 on WSL2 (Ubuntu 24.04, kernel 6.18), and how each was solved.

| # | Symptom | Cause | Fix |
| --- | --- | --- | --- |
| 1 | `libxdp: No bpffs found at /sys/fs/bpf` and `Can't use dispatcher without a working bpffs` | WSL doesn't mount the BPF filesystem at boot. libxdp needs it to pin the dispatcher and programs | `sudo mount -t bpf bpf /sys/fs/bpf`, and add it to `/etc/fstab` to make it permanent ([step 2](#2-mount-the-bpf-filesystem-wsl-only)) |
| 2 | `libxdp: Existing program is not using a dispatcher, can't replace; unload first` and `Device or resource busy(-16)` | An earlier attempt had attached `xdp_count` directly, without libxdp's dispatcher. libxdp won't replace a program it didn't attach | Find it with `sudo bpftool net show dev veth0`, remove it with `sudo ip link set dev veth0 xdpgeneric off`, then load again with `xdp-loader` |
| 3 | `bpftool map dump name proto_stats` prints raw hex instead of `packets` and `bytes`. Loading prints `libbpf: Error in bpf_create_map_xattr(proto_stats): -EINVAL. Retrying without BTF.` | The map's key type is `enum proto_bucket`. The kernel only accepts a plain 32-bit integer as an array map's key type in BTF, so it rejects the type info, and libbpf silently creates the map without it | **Fixed.** Changed the map's key type to `__u32` (`__type(key, __u32)`) and stored the key in a `__u32` variable before the lookup. bpftool now prints `packets` and `bytes` by name |
| 4 | `ping` from client to lb loses 100% of packets. tcpdump shows lb sending the ARP reply, but it never reaches client | Every namespace-side veth was created with the name `veth0`. Ubuntu's udev (`MACAddressPolicy=persistent`) derives a veth's MAC from its name, so all of them got the **same MAC**. The bridge learned that MAC on lb's port and dropped the reply addressed to it | Create the namespace ends with different names (`veth0`..`veth4`), move them into their namespaces, then rename each to `veth0`. The MAC is fixed at creation, so it stays unique |
| 5 | nginx: `bind() to 0.0.0.0:80 failed (13: Permission denied)` in `/tmp/nginx-be1-error.log` | It came from `nginx -t` run **without** sudo to check the configs: only root can use port 80. | Run nginx and `nginx -t` with sudo. Delete leftover files with `rm /tmp/nginx-be*` |
| 6 | The counter shows 6 TCP packets for one curl, but tcpdump in client shows 7. The first SYN appears twice | **Not a bug.** IPVS forwarded the SYN to a backend's MAC that br0 had forgotten (bridge entries expire after 300 s), while lb's ARP cache still had it. A bridge floods frames for unknown MACs to every port, so client received a copy, and tcpdump (promiscuous mode) showed it | Compare at the point the counter sees: `sudo ip netns exec lb tcpdump -ni veth0 -Q in`. `tcpdump -e` shows the copy's destination MAC is a backend's |


## License

Kernel-side BPF code is GPL-2.0, as the kernel requires for the helpers it uses.

## Command reference

Commands used so far, grouped by task. Run them from the project folder.

### Build

```bash
make                                                   # build build/counter.bpf.o (and build/vmlinux.h)
make clean                                             # delete build/
bpftool btf dump file /sys/kernel/btf/vmlinux format c > vmlinux.h   # what make does to generate vmlinux.h
```

### Lab

```bash
./scripts/mini-lab.sh                                  # create the lab, IPVS and nginx
./scripts/mini-lab-cleanup.sh                          # remove all of it
ip netns list                                          # list namespaces
sudo ip netns exec <ns> <command>                      # run a command inside a namespace
sudo ip netns exec <ns> ip -br addr                    # addresses in a namespace
sudo ip netns exec <ns> ip -br link                    # interfaces in a namespace
ip -br link                                            # interfaces in the root namespace (find leftovers)
sudo ip link del <name>                                # delete a leftover interface
bridge fdb show br br0 | grep -v permanent             # MACs the bridge has learned, and on which port
cat /sys/class/net/br0/bridge/ageing_time              # how long the bridge remembers a MAC (hundredths of a second)
sudo ip netns exec <ns> ip neigh show                  # a namespace's ARP cache
```

### IPVS and nginx

```bash
sudo modprobe ip_vs ip_vs_rr                           # load IPVS if ipvsadm can't initialize it
sudo ip netns exec lb ipvsadm -Ln                      # IPVS services and backends
sudo ip netns exec lb ipvsadm -Ln --stats              # connections and packets per backend
for i in 1 2 3 4 5 6; do sudo ip netns exec client curl -s 192.168.100.1; done   # requests through the VIP
sudo nginx -t -c "$PWD/nginx-conf/be1.conf"            # check an nginx config (needs sudo for port 80)
```

### XDP

```bash
mount | grep bpf || sudo mount -t bpf bpf /sys/fs/bpf  # mount bpffs (WSL)
echo 'bpf /sys/fs/bpf bpf defaults 0 0' | sudo tee -a /etc/fstab   # mount it at every boot
sudo nsenter --net=/run/netns/lb xdp-loader load -m skb veth0 build/counter.bpf.o   # load the counter into lb
sudo nsenter --net=/run/netns/lb xdp-loader status veth0                            # what is attached
sudo nsenter --net=/run/netns/lb xdp-loader unload veth0 --all                      # detach everything
sudo nsenter --net=/run/netns/lb bpftool net show dev veth0                         # XDP attachments, bpftool's view
sudo nsenter --net=/run/netns/lb ip link set dev veth0 xdpgeneric off               # remove a program attached without libxdp
sudo bpftool prog show                                 # all loaded BPF programs
sudo bpftool map dump name proto_stats                 # counter values, per CPU
sudo bpftool -j map dump name proto_stats | jq -r '
  .[] | .formatted
  | "key \(.key): \([.values[].value.packets] | add) packets, \([.values[].value.bytes] | add) bytes"'   # totals per protocol
```

### Packet capture

```bash
sudo ip netns exec client tcpdump -ni veth0            # everything client's veth0 sees
sudo ip netns exec client tcpdump -eni veth0 tcp       # with MAC addresses, TCP only
sudo ip netns exec lb tcpdump -ni veth0 -Q in          # only incoming packets: what XDP sees
```
