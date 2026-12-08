# XDP Load Balancer

A small, fast Layer 4 load balancer built with eBPF and XDP, written as a learning project.

## What it does

Many servers can sit behind one public address, called a **virtual IP (VIP)**. Something has to decide which server answers each new connection. That is a load balancer's job.

This one runs as a tiny program inside the Linux kernel, attached to the network card at the **XDP** hook. It handles each packet before the rest of the kernel's networking code runs, which makes it very fast.

For each packet sent to the VIP, it:

1. **Picks a healthy backend server**, using consistent hashing so that adding or removing a server moves as few connections as possible.
2. **Wraps the packet in a tunnel** (IP-in-UDP, called FOU) and sends it to that backend without changing the original packet.
3. **Steps out of the way.** The backend replies directly to the client (*direct server return*), so the load balancer only handles the small incoming side of the traffic.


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


## Stage 0: packet counter test setup

The first XDP program, [bpf/counter.bpf.c](bpf/counter.bpf.c), counts every packet arriving on an interface, grouped by protocol (ARP, ICMP, TCP, UDP and so on). It always returns `XDP_PASS`, so traffic flows normally while it counts.

To test it, [scripts/mini-lab.sh](scripts/mini-lab.sh) builds the smallest possible network: one namespace (a fake second machine) connected to the host by a virtual cable.

```
 root namespace (the host)                          namespace "test"
┌────────────────────────────────────────┐        ┌───────────────────────┐
│                                        │        │                       │
│   bpftool map dump                     │        │   ping 10.0.0.1       │
│          │ reads                       │        │                       │
│          ▼                             │        │                       │
│   ┌─────────────┐                      │        │                       │
│   │ proto_stats │  per-CPU array map   │        │                       │
│   └─────────────┘                      │        │                       │
│          ▲ counts                      │        │                       │
│   xdp_dispatcher ──▶ xdp_count         │        │                       │
│          ▲ XDP hook, skb mode          │  veth  │                       │
│   veth0  10.0.0.1/24  ◀────────────────┼────────┼──  veth1 10.0.0.2/24  │
│                                        │  pair  │                       │
└────────────────────────────────────────┘        └───────────────────────┘
```

Packets sent from `test` leave through `veth1` and arrive on `veth0`, where XDP sees them before the host's network stack does. XDP runs on **receive** only, so the host's replies, which leave through `veth0`, are not counted.

### 1. Build the program

```bash
make
```

### 2. Create the namespace and the veth pair

```bash
sudo ./scripts/mini-lab.sh
```

Check it:

```bash
ip -br addr show veth0                       # veth0@if3  UP  10.0.0.1/24
sudo ip netns exec test ip -br addr          # lo and veth1@if4  UP  10.0.0.2/24
```

### 3. Mount the BPF filesystem (WSL only)

`xdp-loader` pins its programs in `/sys/fs/bpf`. Ubuntu mounts it at boot, but WSL doesn't:

```bash
mount | grep bpf || sudo mount -t bpf bpf /sys/fs/bpf
```

To mount it automatically after every WSL restart:

```bash
echo 'bpf /sys/fs/bpf bpf defaults 0 0' | sudo tee -a /etc/fstab
```

### 4. Load the counter

```bash
sudo xdp-loader load -m skb veth0 build/counter.bpf.o
sudo xdp-loader status veth0
```

```
Interface        Prio  Program name      Mode     ID   Tag               Chain actions
--------------------------------------------------------------------------------------
veth0                  xdp_dispatcher    skb      73   d34ac34c6f15cf6a
 =>              50     xdp_count                 82   8dcff780246d9f0b  XDP_PASS
```

An interface can hold only one XDP program, so libxdp attaches a small **dispatcher** and chains `xdp_count` behind it. That lets several programs share one interface later.

`-m skb` is generic mode: it runs after the kernel has built its packet structure (`sk_buff`). It's slower than native mode, but it works on any interface, which makes it good for testing.

### 5. Send traffic and read the counters

```bash
sudo ip netns exec test ping -c 3 10.0.0.1
sudo bpftool map dump name proto_stats
```

The map is a **per-CPU array**: each CPU keeps its own counters, so you see one value per CPU for every key. Add them up for the total.

```json
[{
        "key": 1,
        "values": [{
                "cpu": 0,
                "value": {
                    "packets": 0,
                    "bytes": 0
                }
            },{
                "cpu": 1,
                "value": {
                    "packets": 4,
                    "bytes": 168
                }
            }, ...
```

How to read it:
- **`"key": 1`** is the second entry of `enum proto_bucket` in the program: ARP. The keys are `0` other, `1` ARP, `2` IPv6, `3` ICMP, `4` TCP, `5` UDP, `6` other IPv4.
- **`values`** holds one entry per CPU. Here CPU 1 counted 4 ARP packets, 168 bytes in total (42 bytes each).

The output looks like JSON because the program is built with `-g`, which includes BTF type info. bpftool uses it to decode the raw bytes into named fields. Without BTF it can only print hex.

To get one total per protocol, use JSON output (`-j`) and sum the CPUs with `jq`:

```bash
sudo bpftool -j map dump name proto_stats | jq -r '
  .[] | .formatted
  | "key \(.key): \([.values[].value.packets] | add) packets, \([.values[].value.bytes] | add) bytes"'
```

```
key 0: 0 packets, 0 bytes
key 1: 4 packets, 168 bytes
...
```

### 6. Clean up

```bash
./scripts/mini-lab-cleanup.sh
```

It unloads the XDP programs, deletes the veth pair and deletes the namespace. See the comments in the script for details.

Run the cleanup before running the script again, otherwise `ip netns add test` fails because `test` already exists.

## Issues faced and fixes

Problems hit while setting up stage 0 on WSL2 (Ubuntu 24.04, kernel 6.18), and how each was solved.

| # | Symptom | Cause | Fix |
| --- | --- | --- | --- |
| 1 | `libxdp: No bpffs found at /sys/fs/bpf` and `Can't use dispatcher without a working bpffs` | WSL doesn't mount the BPF filesystem at boot. libxdp needs it to pin the dispatcher and programs | `sudo mount -t bpf bpf /sys/fs/bpf`, and add it to `/etc/fstab` to make it permanent ([step 3](#3-mount-the-bpf-filesystem-wsl-only)) |
| 2 | `libxdp: Existing program is not using a dispatcher, can't replace; unload first` and `Device or resource busy(-16)` | An earlier attempt had attached `xdp_count` directly, without libxdp's dispatcher. libxdp won't replace a program it didn't attach | Find it with `sudo bpftool net show dev veth0`, remove it with `sudo ip link set dev veth0 xdpgeneric off`, then load again with `xdp-loader` |
| 3 | `bpftool map dump name proto_stats` prints raw hex instead of `packets` and `bytes`. Loading prints `libbpf: Error in bpf_create_map_xattr(proto_stats): -EINVAL. Retrying without BTF.` | The map's key type is `enum proto_bucket`. The kernel only accepts a plain 32-bit integer as an array map's key type in BTF, so it rejects the type info, and libbpf silently creates the map without it | **Fixed.** Changed the map's key type to `__u32` (`__type(key, __u32)`) and stored the key in a `__u32` variable before the lookup. bpftool now prints `packets` and `bytes` by name |


## License

Kernel-side BPF code is GPL-2.0, as the kernel requires for the helpers it uses.

## Project milestones

| Milestone | What gets built | Status |
| --- | --- | --- |
| 0 | Lab of virtual machines (network namespaces), toolchain, first XDP program | In progress |
| 1 | Parse packets and recognise VIP traffic | |
| 2 | Forward to one backend through a tunnel | |
| 3 | Many backends with Maglev hashing | |
| 4 | Connection tracking | |
| 5 | Control plane in Go (health checks, live table updates, Kubernetes) | |
| 6 | Benchmarks against IPVS and DPDK | |
| 7 | Deployment on Azure Kubernetes Service, GTP-U (5G) mode | |
| 8 | Write-up | |
