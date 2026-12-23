# Command reference

Commands used so far, grouped by task. Run them from the project folder.

## Build

```bash
make                                                   # build build/counter.bpf.o and build/xdp_lb.bpf.o (and build/vmlinux.h)
make clean                                             # delete build/
bpftool btf dump file /sys/kernel/btf/vmlinux format c > vmlinux.h   # what make does to generate vmlinux.h
```

## Lab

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
sudo ip netns exec client taskset -c 2 curl -s 192.168.100.1   # run a command pinned to CPU 2
for p in $(pgrep nginx); do sudo taskset -pc 2 $p; done        # pin all running nginx processes to CPU 2
```

## IPVS and nginx

```bash
sudo modprobe ip_vs ip_vs_rr                           # load IPVS if ipvsadm can't initialize it
sudo ip netns exec lb ipvsadm -Ln                      # IPVS services and backends
sudo ip netns exec lb ipvsadm -Ln --stats              # connections and packets per backend
sudo ip netns exec lb ipvsadm -Lnc                     # IPVS connection entries (TCP and UDP)
for i in 1 2 3 4 5 6; do sudo ip netns exec client curl -s 192.168.100.1; done   # requests through the VIP
sudo ip netns exec client curl -s 192.168.100.1:8080   # TCP to a port that isn't a VIP (fails, as expected)
echo hello | sudo ip netns exec client nc -u -w1 192.168.100.1 5000              # one UDP datagram to the VIP
sudo ip netns exec lb ipvsadm -A -u 192.168.100.1:5000 -s rr                     # UDP service (mini-lab.sh adds it)
sudo ip netns exec lb ipvsadm -a -u 192.168.100.1:5000 -r 10.10.0.11:5000 -g     # add a backend to it, direct routing
sudo nginx -t -c "$PWD/nginx-conf/be1.conf"            # check an nginx config (needs sudo for port 80)
```

## XDP

```bash
mount | grep bpf || sudo mount -t bpf bpf /sys/fs/bpf  # mount bpffs (WSL)
echo 'bpf /sys/fs/bpf bpf defaults 0 0' | sudo tee -a /etc/fstab   # mount it at every boot
sudo nsenter --net=/run/netns/lb xdp-loader load -m skb veth0 build/counter.bpf.o   # load the counter into lb
sudo nsenter --net=/run/netns/lb xdp-loader load -m skb veth0 build/xdp_lb.bpf.o    # load the load balancer into lb (unload the counter first)
sudo nsenter --net=/run/netns/lb xdp-loader status veth0                            # what is attached
sudo nsenter --net=/run/netns/lb xdp-loader unload veth0 --all                      # detach everything
sudo nsenter --net=/run/netns/lb bpftool net show dev veth0                         # XDP attachments, bpftool's view
sudo nsenter --net=/run/netns/lb ip link set dev veth0 xdpgeneric off               # remove a program attached without libxdp
sudo bpftool prog show                                 # all loaded BPF programs
sudo bpftool -d prog load build/xdp_lb.bpf.o /sys/fs/bpf/xdp_lb_test   # run the verifier without attaching; -d prints its log even on success
sudo rm /sys/fs/bpf/xdp_lb_test                        # remove the test pin after a successful load
sudo bpftool map dump name proto_stats                 # counter values, per CPU
sudo bpftool -j map dump name proto_stats | jq -r '
  .[] | .formatted
  | "key \(.key): \([.values[].value.packets] | add) packets, \([.values[].value.bytes] | add) bytes"'   # totals per protocol
```

## VIP maps (stage 1)

```bash
printf '%02x ' 192 168 100 1; echo                     # an IP address as hex bytes: c0 a8 64 01
printf '%02x %02x\n' $((5000 >> 8)) $((5000 & 255))    # a port as network-order bytes: 13 88
sudo bpftool map update name vip_map key hex c0 a8 64 01 00 50 06 00 value hex 00 00 00 00   # add VIP 192.168.100.1:80 TCP, vip_id 0
sudo bpftool map update name vip_map key hex c0 a8 64 01 13 88 11 00 value hex 01 00 00 00   # add VIP 192.168.100.1:5000 UDP, vip_id 1
sudo bpftool map dump name vip_map                     # list the VIPs (IP and port show as little-endian numbers)
sudo bpftool -j map dump name vip_map | jq '.[].key'   # the raw key bytes, to check byte order
sudo bpftool map delete name vip_map key hex c0 a8 64 01 00 50 06 00   # remove a VIP
sudo bpftool map lookup name vip_stats key hex 00 00 00 00             # packets and bytes for vip_id 0, per CPU
sudo bpftool map lookup name vip_stats key hex 01 00 00 00             # the same for vip_id 1
```

## Tunnel forwarding (stage 2)

```bash
sudo ip -n lb link set dev veth0 xdpgeneric obj build/xdp_lb.bpf.o sec xdp   # attach without xdp-loader (its dispatcher can't take adjust_head programs)
sudo ip -n lb link show veth0                                                # shows "prog/xdp id ..." when attached
sudo ip -n lb link set dev veth0 xdpgeneric off                              # detach it
sudo ip -n lb neigh show 10.10.0.11                                          # lb's ARP entry for be1 (bpf_fib_lookup needs it)
BE1_MAC=$(sudo ip -n be1 -br link show veth0 | awk '{print $3}')             # be1's MAC
sudo ip -n lb neigh replace 10.10.0.11 lladdr "$BE1_MAC" dev veth0 nud permanent   # permanent ARP entry (mini-lab.sh adds it)
sudo ip netns exec lb sysctl net.ipv4.ip_forward                             # must be 1, or bpf_fib_lookup returns FWD_DISABLED
sudo ip netns exec client curl -s -m 3 192.168.100.1                         # one request, give up after 3 seconds
dpkg -l xdp-tools libxdp1                                                    # installed xdp-tools version
```

## Backend tunnel (stage 2)

```bash
sudo modprobe fou && sudo modprobe ipip                # FOU and IPIP decap modules (kernel-wide, mini-lab.sh loads them)
lsmod | grep -E 'fou|ipip'                             # loaded as modules? (built-in ones don't show here)
zcat /proc/config.gz | grep -E 'CONFIG_NET_FOU|CONFIG_NET_IPIP'   # does the kernel have them at all (=y or =m)
sudo ip netns exec be1 ip fou add port 5000 ipproto 4  # receive FOU on UDP 5000, hand the payload to IPIP
sudo ip netns exec be1 ip fou show                     # FOU ports in be1
sudo ip netns exec be1 ip link set tunl0 up            # catch-all IPIP interface the inner packets arrive on
sudo ip -n be1 link show tunl0                         # check it exists and is UP
sudo ip netns exec be1 sysctl -w net.ipv4.conf.all.rp_filter=0 net.ipv4.conf.tunl0.rp_filter=0   # accept the client's packets on tunl0
sudo ip netns exec be1 sysctl net.ipv4.conf.all.rp_filter net.ipv4.conf.tunl0.rp_filter          # check both are 0
```

## Debugging XDP

```bash
sudo bpftool prog tracelog                             # bpf_printk output from every program
sudo cat /sys/kernel/tracing/trace_pipe                # the same, read directly
sudo bpftool prog tracelog | grep -v PASS              # hide the lines for passed packets
sudo bash -c 'echo 1 > /sys/kernel/tracing/events/xdp/xdp_exception/enable; cat /sys/kernel/tracing/trace_pipe'   # log every XDP_ABORTED
sudo bash -c 'echo 0 > /sys/kernel/tracing/events/xdp/xdp_exception/enable'     # stop logging them
sudo nsenter --net=/run/netns/lb xdpdump -i veth0 --rx-capture entry,exit       # packets before and after the program, with its action
sudo nsenter --net=/run/netns/lb xdpdump -i veth0 --rx-capture entry,exit --use-pcap -w lb_xdp.pcap   # save them as classic pcap for Wireshark
```

## Packet capture

```bash
sudo ip netns exec client tcpdump -ni veth0            # everything client's veth0 sees
sudo ip netns exec client tcpdump -eni veth0 tcp       # with MAC addresses, TCP only
sudo ip netns exec lb tcpdump -ni veth0 -Q in          # only incoming packets: what XDP sees
sudo ip netns exec lb tcpdump -eni veth0 -Q out        # only outgoing packets, e.g. IPVS forwarding to a backend
sudo ip netns exec lb tcpdump -eni any                 # both directions, each packet labelled In or Out
sudo ip netns exec lb tcpdump -eni veth0 -w lb.pcap    # save to a file, for Wireshark
tcpdump -nnvv -e -r lb.pcap                            # read a saved file
sudo tcpdump -eni veth-lb -vv udp                      # root namespace: what lb sends out, including XDP_TX packets
sudo ip netns exec be1 tcpdump -eni veth0 -vv udp      # the tunnelled packets arriving at be1
sudo ip netns exec be1 tcpdump -eni veth0 -vv          # be1's wire: tunnelled requests in, DSR replies out to the client
sudo ip netns exec be1 tcpdump -ni tunl0               # the client's packets after be1 unwraps them
