#!/usr/bin/env bash
#
# Stage 0 lab: five namespaces (fake machines) on one bridge (a fake switch).
#
#                           br0 (bridge, root namespace)
#          ┌───────────┬───────────┼───────────┬────────────┐
#       veth-lb    veth-be1    veth-be2    veth-be3   veth-client   (bridge side)
#          │           │           │           │            │
#        veth0       veth0       veth0       veth0        veth0     (namespace side)
#          lb         be1         be2         be3        client
#      10.10.0.2   10.10.0.11  10.10.0.12  10.10.0.13   10.10.0.10
#
# Run:      ./scripts/mini-lab.sh             (calls sudo itself)
# Clean up: ./scripts/mini-lab-cleanup.sh
#
# Run the cleanup before running this again: with `set -e` the script stops
# at the first command that fails, and `ip link add name br0` fails if the
# lab already exists.
#
# Load the XDP counter into the lb namespace with nsenter, not `ip netns exec`.
# `ip netns exec` remounts /sys, which hides /sys/fs/bpf, and xdp-loader needs it.
# nsenter --net switches only the network namespace and leaves mounts alone:
#   sudo nsenter --net=/run/netns/lb xdp-loader load -m skb veth0 build/counter.bpf.o
#   sudo nsenter --net=/run/netns/lb xdp-loader status veth0

# Strict mode: stop at the first failing command (-e), treat unset variables
# as errors (-u), and fail a pipeline if any command in it fails (pipefail).
set -euo pipefail

# With the br_netfilter module loaded (Docker Desktop loads it in WSL), frames
# crossing a bridge also go through iptables, and Docker's FORWARD DROP policy
# can silently drop lab traffic. Turn that off. The file only exists when
# br_netfilter is loaded, so skip it otherwise.
#if [[ -e /proc/sys/net/bridge/bridge-nf-call-iptables ]]; then
#  sudo sysctl -q -w net.bridge.bridge-nf-call-iptables=0
#fi

# Create the bridge interface: a virtual switch that every namespace plugs into
sudo ip link add name br0 type bridge

# Bring the bridge up
sudo ip link set dev br0 up

# Create the namespaces: each is a separate copy of the kernel's network stack,
# with its own interfaces, addresses and routes. Each behaves like a separate machine.
sudo ip netns add lb
sudo ip netns add be1
sudo ip netns add be2
sudo ip netns add be3
sudo ip netns add client

# Add a veth pair (a virtual cable) for each namespace. One end goes into the
# namespace; the other end (veth-lb, veth-be1, ...) stays in the root namespace
# for the bridge.
#
# Why the namespace ends are created with different names (veth0..veth4) and
# then renamed to veth0: on Ubuntu, udev gives each new veth a MAC address
# derived from its name (systemd MACAddressPolicy=persistent). Creating them
# all as veth0 gives every namespace the SAME MAC, and the bridge then drops
# the replies. The MAC is fixed at creation, so renaming afterwards keeps it unique.
sudo ip link add veth-lb type veth peer name veth0
sudo ip link set veth0 netns lb
sudo ip link add veth-be1 type veth peer name veth1
sudo ip link set veth1 netns be1
sudo ip -n be1 link set veth1 name veth0
sudo ip link add veth-be2 type veth peer name veth2
sudo ip link set veth2 netns be2
sudo ip -n be2 link set veth2 name veth0
sudo ip link add veth-be3 type veth peer name veth3
sudo ip link set veth3 netns be3
sudo ip -n be3 link set veth3 name veth0
sudo ip link add veth-client type veth peer name veth4
sudo ip link set veth4 netns client
sudo ip -n client link set veth4 name veth0

# Plug the bridge-side ends into br0 and bring them up. A veth pair only passes
# traffic when both ends are up; otherwise veth0 inside the namespace shows LOWERLAYERDOWN.
sudo ip link set veth-lb master br0
sudo ip link set veth-lb up
sudo ip link set veth-be1 master br0
sudo ip link set veth-be1 up
sudo ip link set veth-be2 master br0
sudo ip link set veth-be2 up
sudo ip link set veth-be3 master br0
sudo ip link set veth-be3 up
sudo ip link set veth-client master br0
sudo ip link set veth-client up

# Configure ip addresses in all namespaces and bring up their interfaces.
# A new namespace starts with every interface down, including loopback.
# `ip addr` only sets the address; bringing the link up is a separate `ip link` command.
sudo ip netns exec lb ip addr add 10.10.0.2/24 dev veth0
sudo ip netns exec lb ip link set veth0 up
sudo ip netns exec lb ip link set lo up
sudo ip netns exec be1 ip addr add 10.10.0.11/24 dev veth0
sudo ip netns exec be1 ip link set veth0 up
sudo ip netns exec be1 ip link set lo up
sudo ip netns exec be2 ip addr add 10.10.0.12/24 dev veth0
sudo ip netns exec be2 ip link set veth0 up
sudo ip netns exec be2 ip link set lo up
sudo ip netns exec be3 ip addr add 10.10.0.13/24 dev veth0
sudo ip netns exec be3 ip link set veth0 up
sudo ip netns exec be3 ip link set lo up
sudo ip netns exec client ip addr add 10.10.0.10/24 dev veth0
sudo ip netns exec client ip link set veth0 up
sudo ip netns exec client ip link set lo up

# Configure the client to route traffic to the load balancer's virtual IP
sudo ip netns exec client ip route add 192.168.100.1/32 via 10.10.0.2

# Load balancer: put the virtual IP (VIP) on lo so packets to it are delivered
# locally, where IPVS picks them up and forwards each new connection to a backend.
sudo ip netns exec lb ip addr add 192.168.100.1/32 dev lo
sudo ip netns exec lb ipvsadm -A -t 192.168.100.1:80 -s rr                 # virtual service, round robin
sudo ip netns exec lb ipvsadm -a -t 192.168.100.1:80 -r 10.10.0.11:80 -g   # -g = direct routing (DSR)
sudo ip netns exec lb ipvsadm -a -t 192.168.100.1:80 -r 10.10.0.12:80 -g
sudo ip netns exec lb ipvsadm -a -t 192.168.100.1:80 -r 10.10.0.13:80 -g

# A UDP service on port 5000, to test UDP VIPs: -u instead of -t. UDP has no
# connections, so IPVS treats packets with the same source IP and port as one
# "connection" until its UDP timeout (5 minutes) and keeps them on one backend.
# Nothing listens on UDP 5000 in the backends, so each one answers with an
# ICMP "port unreachable", sent straight to the client (direct routing).
sudo ip netns exec lb ipvsadm -A -u 192.168.100.1:5000 -s rr
sudo ip netns exec lb ipvsadm -a -u 192.168.100.1:5000 -r 10.10.0.11:5000 -g
sudo ip netns exec lb ipvsadm -a -u 192.168.100.1:5000 -r 10.10.0.12:5000 -g
sudo ip netns exec lb ipvsadm -a -u 192.168.100.1:5000 -r 10.10.0.13:5000 -g

# Backends: with direct routing, IPVS changes only the destination MAC, so the
# packet still has the VIP as its destination IP. Each backend needs the VIP on
# lo to accept it, and replies straight to the client with the VIP as source.
#
# All four machines now own the VIP, so only lb may answer ARP for it, or a
# backend could take traffic meant for lb:
#   arp_ignore=1    answer ARP only for addresses on the interface the request
#                   arrived on (the VIP is on lo, not veth0, so no answer)
#   arp_announce=2  never use the VIP as the source of outgoing ARP requests
sudo ip netns exec be1 ip addr add 192.168.100.1/32 dev lo
sudo ip netns exec be1 sysctl -w net.ipv4.conf.all.arp_ignore=1 net.ipv4.conf.all.arp_announce=2
sudo ip netns exec be2 ip addr add 192.168.100.1/32 dev lo
sudo ip netns exec be2 sysctl -w net.ipv4.conf.all.arp_ignore=1 net.ipv4.conf.all.arp_announce=2
sudo ip netns exec be3 ip addr add 192.168.100.1/32 dev lo
sudo ip netns exec be3 sysctl -w net.ipv4.conf.all.arp_ignore=1 net.ipv4.conf.all.arp_announce=2

# Start one nginx per backend, each with its own config from nginx-conf/.
# Running it with `ip netns exec` makes it listen on that namespace's port 80,
# so the three instances don't clash. nginx resolves a relative -c path against
# its own install prefix, not the current directory, so build an absolute path
# from this script's location. The master process goes to the background, so
# the script carries on.
REPO_DIR="$(cd "$(dirname "$0")/.." && pwd)"
sudo ip netns exec be1 nginx -c "$REPO_DIR/nginx-conf/be1.conf"
sudo ip netns exec be2 nginx -c "$REPO_DIR/nginx-conf/be2.conf"
sudo ip netns exec be3 nginx -c "$REPO_DIR/nginx-conf/be3.conf"

# Enabling ip forwarding on the load balancer
sudo ip netns exec lb sysctl -w net.ipv4.ip_forward=1

# Stage 2: a permanent ARP entry for be1 in lb. The XDP program asks for be1's
# MAC with bpf_fib_lookup(), which only reads lb's neighbour table and never
# sends an ARP request. lb's own stack sends nothing to be1, so without this
# entry the lookup returns NO_NEIGH (rc 7) and the program drops the packet.
# "nud permanent" means the entry never expires.
BE1_MAC=$(sudo ip -n be1 -br link show veth0 | awk '{print $3}')
sudo ip -n lb neigh replace 10.10.0.11 lladdr "$BE1_MAC" dev veth0 nud permanent

sudo modprobe fou
sudo modprobe ipip   

# FOU: UDP port 5000 carries IPIP. FOU ports are per namespace, so run it inside each backend.
sudo ip netns exec be1 ip fou add port 5000 ipproto 4
sudo ip netns exec be2 ip fou add port 5000 ipproto 4
sudo ip netns exec be3 ip fou add port 5000 ipproto 4

#  A tunnel interface to receive on. Loading the ipip module usually creates a catch-all
#    "tunl0" in every namespace; it just needs to be up.
sudo ip netns exec be1 ip link set tunl0 up
sudo ip netns exec be2 ip link set tunl0 up
sudo ip netns exec be3 ip link set tunl0 up

# Turn off reverse-path filtering: the inner packet arrives on tunl0, but the route back to
#    the client is via veth0, and strict rp_filter would drop it.
sudo ip netns exec be1 sysctl -qw net.ipv4.conf.all.rp_filter=0 net.ipv4.conf.tunl0.rp_filter=0
sudo ip netns exec be2 sysctl -qw net.ipv4.conf.all.rp_filter=0 net.ipv4.conf.tunl0.rp_filter=0
sudo ip netns exec be3 sysctl -qw net.ipv4.conf.all.rp_filter=0 net.ipv4.conf.tunl0.rp_filter=0

# If tunl0 doesn't exist in the namespace, create a tunnel with no remote address,
# which accepts packets from any sender:
#sudo ip netns exec be1 ip link add name ipip0 type ipip local 10.10.0.11
#sudo ip netns exec be1 ip link set ipip0 up
#sudo ip netns exec be2 ip link add name ipip0 type ipip local 10.10.0.12
#sudo ip netns exec be2 ip link set ipip0 up
#sudo ip netns exec be3 ip link add name ipip0 type ipip local 10.10.0.13
#sudo ip netns exec be3 ip link set ipip0 up