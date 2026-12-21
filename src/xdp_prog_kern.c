#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>
#include <linux/if_ether.h>
#include <bpf/bpf_endian.h>
#include <linux/ip.h>
#include <linux/in.h>

/*
struct ethhdr {
    unsigned char h_dest[6];
    unsigned char h_source[6];
    __be16 h_proto;
};
*/

/*
IPv4 -> 0x0800
IPv6 -> 0x86DD
ARP -> 0x0806
*/

SEC("xdp")
int xdp_monitor(struct xdp_md *ctx) {
    void *data = (void *)(long)ctx->data;
    void *data_end = (void *)(long)ctx->data_end;

    struct ethhdr *eth = data;
    if ((void *)(eth + 1) > data_end)
        return XDP_PASS;


    __u16 h_proto = bpf_ntohs(eth->h_proto);

    if (h_proto != ETH_P_IP)
        return XDP_PASS;

    bpf_printk("IPv4 packet detected\n");

    struct iphdr *ip = (struct iphdr *)(eth + 1);

    if ((void *)(ip + 1) > data_end)
        return XDP_PASS;

    if (ip->protocol != IPPROTO_TCP)
        return XDP_PASS;

    bpf_printk("TCP packet detected\n");


    return XDP_PASS;
}

char LICENSE[] SEC("license") = "GPL";