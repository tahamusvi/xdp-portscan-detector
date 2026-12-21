git pull
make


sudo ip link set dev xsp-host xdp off
sudo ip link set dev xsp-host xdp obj xdp_prog_kern.o sec xdp


sudo cat /sys/kernel/tracing/trace_pipe
sudo ip netns exec xsp-ns ping -c 4 10.20.0.1