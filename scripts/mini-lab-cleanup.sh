#!/usr/bin/env bash
#
# Stage 0 lab cleanup: undoes everything mini-lab.sh and xdp-loader set up.
#
# Run: ./scripts/mini-lab-cleanup.sh             (calls sudo itself)
#
# No `set -e` here on purpose: if one step fails (say the program was never
# loaded), the remaining steps should still run.

# Detach the XDP programs from veth0 inside the lb namespace: the dispatcher
# and xdp_count behind it. This must happen before the interfaces are deleted,
# otherwise libxdp's pins in /sys/fs/bpf/xdp/ are left behind, stale.
# nsenter --net switches only the network namespace; `ip netns exec` would
# remount /sys and hide /sys/fs/bpf from xdp-loader.
# The proto_stats map is freed once no program uses it, so the counters are lost.
sudo nsenter --net=/run/netns/lb xdp-loader unload veth0 --all

# Stop the backend nginx instances. Deleting a namespace does NOT kill the
# processes running in it, so without this they keep running (and keep their
# PID files) after the lab is gone. `-s quit` reads the PID file named in the
# config and asks that nginx to finish open requests and exit. It only sends a
# signal, so it doesn't need to run inside the namespace.
REPO_DIR="$(cd "$(dirname "$0")/.." && pwd)"
sudo nginx -c "$REPO_DIR/nginx-conf/be1.conf" -s quit
sudo nginx -c "$REPO_DIR/nginx-conf/be2.conf" -s quit
sudo nginx -c "$REPO_DIR/nginx-conf/be3.conf" -s quit

# Delete the veth pairs by their bridge-side ends. Deleting one end deletes
# the whole cable, so the veth0 inside each namespace disappears too.
sudo ip link del veth-lb
sudo ip link del veth-be1
sudo ip link del veth-be2
sudo ip link del veth-be3
sudo ip link del veth-client

# Delete the namespaces. Each one's network stack (lo, routes) goes with it.
sudo ip netns del lb
sudo ip netns del be1
sudo ip netns del be2
sudo ip netns del be3
sudo ip netns del client

# Delete the bridge interface
sudo ip link del br0
