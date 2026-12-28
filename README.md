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
| [0](docs/stage-0.md) | Lab of virtual machines (network namespaces), toolchain, IPVS load balancer as the baseline, first XDP program (packet counter) | Done |
| [1](docs/stage-1.md) | Parse packets and recognise VIP traffic | Done |
| [2](docs/stage-2.md) | Forward to one backend through a tunnel | Done |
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
make          # generates build/vmlinux.h, then compiles every program in bpf/ into build/ (counter.bpf.o, xdp_lb.bpf.o)
make clean    # deletes build/
```

## Documentation

Each stage has its own guide, with the steps to run it and the problems hit along the way:

| Guide | What's in it |
| --- | --- |
| [Stage 0](docs/stage-0.md) | The namespace lab, IPVS with direct server return, and the XDP packet counter |
| [Stage 1](docs/stage-1.md) | `xdp_lb`: parsing headers, the VIP maps, and reading verifier errors |
| [Stage 2](docs/stage-2.md) | FOU encapsulation, `bpf_fib_lookup`, unwrapping the tunnel on the backends, direct server return, and debugging XDP with `bpf_printk` and `xdpdump` |
| [Command reference](docs/commands.md) | Every command used so far, grouped by task |

Each finished stage gets a git tag (`stage-0`, `stage-1`, ...), so you can see the repo exactly as it was at the end of that stage.

## License

Kernel-side BPF code is GPL-2.0, as the kernel requires for the helpers it uses.

