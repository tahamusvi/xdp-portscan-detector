
# XDP Port Scan Detector

A TCP SYN rate monitor and port scan detector
using XDP and eBPF in C.

## Features

- Per-source IP SYN counting
- Distinct destination port tracking
- 10-second sliding window
- Threshold-based alerts
- Kernel-space packet processing

## Build & Run

```bash
make

sudo ip link set dev xspr-host xdp obj xdp_prog_kern.o sec xdp

sudo bpftool map show

sudo ./xdp_prog_user
```

Update the map IDs in `src/xdp_prog_user.c`
and rebuild if they have changed.

## Testing

Tested using Nmap inside an isolated network namespace:

```bash
sudo ip netns exec xspr nmap -sS -p 1-100 10.30.0.1
```

## Performance

Measured using bpftool and ethtool.

| Scanned Ports | Avg. XDP Execution | XDP Drops |
|---:|---:|---:|
| 100 | 4.034 µs | 0 |
| 1,000 | 2.879 µs | 0 |
| 10,000 | 2.644 µs | 0 |

## Limitations

IPv4 TCP SYN monitoring only. Map IDs are configured
manually, and expired entries are not automatically removed.

## Author

Taha Mousavi
