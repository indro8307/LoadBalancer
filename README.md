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
  clang llvm libbpf-dev libelf-dev zlib1g-dev pkg-config make gcc cmake \
  xdp-tools ipvsadm nginx tcpdump iperf3 jq curl iproute2
```

| Package | Why it's needed |
| --- | --- |
| `clang`, `llvm` | Compile C into BPF bytecode (`clang -target bpf`) and inspect it |
| `libbpf-dev` | Headers for BPF programs (`bpf_helpers.h`) and the library that loads them |
| `cmake` | Build system (version 3.20 or newer) |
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
cmake -B build          # configure: checks that clang and bpftool exist, writes build files
cmake --build build     # build: generates build/vmlinux.h, then compiles each bpf/*.bpf.c
```

The result is one BPF object per program, for example `build/counter.bpf.o`. Running `cmake --build build` again only rebuilds what changed. New files in `bpf/` are picked up automatically.

### Cleaning

| Command | What it removes | When to use it |
| --- | --- | --- |
| `cmake --build build --target clean` | Build outputs only (`*.bpf.o`, `vmlinux.h`). CMake's configuration stays | Everyday rebuilds. Afterwards, just run `cmake --build build` |
| `cmake --build build --clean-first` | Same as above, then builds again in one step | A quick full rebuild |
| `rm -rf build` | Everything, including CMake's cache | After big changes to `CMakeLists.txt`, after changing a cache variable such as `VMLINUX_BTF`, or when CMake behaves strangely. Afterwards, run both commands above again |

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
