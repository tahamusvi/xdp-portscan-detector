#!/usr/bin/env bash

set -e

ip netns add xsp-ns

ip link add xsp-host type veth peer name xsp-client

ip link set xsp-client netns xsp-ns

ip addr add 10.20.0.1/24 dev xsp-host
ip netns exec xsp-ns ip addr add 10.20.0.2/24 dev xsp-client

ip link set xsp-host up
ip netns exec xsp-ns ip link set xsp-client up
ip netns exec xsp-ns ip link set lo up