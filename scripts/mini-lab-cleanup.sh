#!/usr/bin/env bash
#
# Stage 0 mini lab cleanup: undoes everything mini-lab.sh and xdp-loader set up.
#
# Run: ./scripts/mini-lab-cleanup.sh
#
# No `set -e` here on purpose: if one step fails (say the program was never
# loaded), the remaining steps should still run.

# Detach the XDP programs from veth0: the dispatcher and xdp_count behind it.
# libxdp also removes their pins from /sys/fs/bpf. The proto_stats map is freed
# once no program uses it, so the counters are lost.
sudo xdp-loader unload veth0 --all

# Delete the veth pair. Deleting one end deletes the whole cable,
# so veth1 inside "test" disappears too.
sudo ip link del veth0

# Delete the namespace. Its network stack (lo, routes) goes with it.
sudo ip netns del test
