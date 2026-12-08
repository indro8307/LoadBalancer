#!/usr/bin/env bash
#
# Stage 0 mini lab: one namespace ("test") joined to the host by a veth pair.
#
#   host (root namespace)                namespace "test"
#   veth0 10.0.0.1/24  <---- veth ---->  veth1 10.0.0.2/24
#
# The XDP counter is attached to veth0, so packets sent from "test" are counted.
#
# Run:      sudo ./scripts/mini-lab.sh
# Clean up: ./scripts/mini-lab-cleanup.sh

# Strict mode: stop at the first failing command (-e), treat unset variables
# as errors (-u), and fail a pipeline if any command in it fails (pipefail).
set -euo pipefail

# Create the namespace: a separate copy of the kernel's network stack, with its
# own interfaces, addresses and routes. It behaves like a second machine.
ip netns add test

# Create a veth pair: a virtual cable. A packet sent into one end comes out of the other.
ip link add veth0 type veth peer name veth1

# Move one end of the cable into the namespace. veth0 stays on the host.
ip link set veth1 netns test

# Host end: give it an address and bring it up.
ip addr add 10.0.0.1/24 dev veth0
ip link set veth0 up

# Namespace end: same, but run inside "test", where veth1 now lives.
ip netns exec test ip addr add 10.0.0.2/24 dev veth1
ip netns exec test ip link set veth1 up

# A new namespace starts with every interface down, including loopback.
ip netns exec test ip link set lo up
