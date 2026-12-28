#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>

/*
struct ethhdr *eth = data;
*/
#include <linux/if_ether.h>

/*
bpf_ntohs()
*/
#include <bpf/bpf_endian.h>


/*
struct iphdr
*/
#include <linux/ip.h>



/*
IPPROTO_TCP
*/
#include <linux/in.h>



/*
tcphdr
*/
#include <linux/tcp.h>

/*
struct xdp_md {
    __u32 data;
    __u32 data_end;
    // Other fields
};

struct ethhdr {
    unsigned char h_dest[6];
    unsigned char h_source[6];
    __be16 h_proto;
};
*/

struct port_key {
    __u32 saddr;
    __u16 dest_port;
    __u16 pad;
};

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 100000);
    __type(key, struct port_key);
    __type(value, __u64);
} port_seen SEC(".maps");


struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 10000);
    __type(key, __u32);
    __type(value, __u64);
} syn_counts SEC(".maps");



SEC("xdp")
int xdp_monitor(struct xdp_md *ctx){
    void *data = (void *) (long)ctx->data;
    void *data_end = (void *) (long)ctx->data_end;


    struct ethhdr *eth = data;

    if ((void *)(eth + 1) > data_end){
        return XDP_PASS;
    }

    __u16 proto = bpf_ntohs(eth->h_proto);

    if (proto != ETH_P_IP)
    {
        return XDP_PASS;
    }


    struct iphdr *iph = (struct iphdr *)(eth + 1);

    if ((void *)(iph + 1) > data_end){
        return XDP_PASS;
    }

    if (iph->version != 4){
        return XDP_PASS;
    }

    __u16 frag = bpf_ntohs(iph->frag_off) & 0x3FFF;

    if (frag != 0) {
        return XDP_PASS;
    }



    if (iph->protocol != IPPROTO_TCP){
        return XDP_PASS;
    }

    bpf_printk("this is tcp!");


    if ((__u8)iph->ihl < 5){
        return XDP_PASS;
    }

    __u32 ip_header_len = iph->ihl * 4;


    struct tcphdr *tcp = (struct tcphdr *)((char *)iph + ip_header_len);

    if ((void *)(tcp + 1) > data_end){
        return XDP_PASS;
    }



    __u16 ip_total_len = bpf_ntohs(iph->tot_len);

    if (ip_total_len < ip_header_len + sizeof(struct tcphdr)){
        return XDP_PASS;
    }




    if ((tcp->syn==1) && (tcp->ack==0)){
        __u64 now = bpf_ktime_get_ns();

        bpf_printk("SYN packet detected!");
        



        __u32 saddr = iph->saddr;
        __u16 dest_port = bpf_ntohs(tcp->dest);

        __u64 *count = bpf_map_lookup_elem(&syn_counts,&saddr);

        /* phase 2 - for port */
        struct port_key pkey;

        pkey.saddr = saddr;
        pkey.dest_port = dest_port;
        pkey.pad = 0;



        bpf_map_update_elem(&port_seen, &pkey, &now, BPF_ANY);
        /*   */

        if (count){
            // *count += 1;
            __sync_fetch_and_add(count, 1);
        }
        else{
            __u64 value = 1;
            bpf_map_update_elem(&syn_counts, &saddr, &value, BPF_NOEXIST);
        }

        bpf_printk("port: %u",dest_port);
    }


    return XDP_PASS;
}

char LICENSE[] SEC("license") = "GPL";