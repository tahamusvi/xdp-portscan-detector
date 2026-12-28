#include <stdio.h>
#include <bpf/bpf.h>
#include <unistd.h>

/*
convert to ip 
*/
#include <arpa/inet.h>


/*
clock_gettime()
get time

struct timespec {
    time_t tv_sec;
    long tv_nsec;
};
*/
#include <time.h>

#define SYN_THRESHOLD 10
#define WINDOW_NS (10ULL * 1000000000ULL)
#define PORT_THRESHOLD 5

struct port_key {
    __u32 saddr;
    __u16 dest_port;
    __u16 pad;
};

struct source_stats {
    __u32 ip;
    __u64 previous_count;
    __u32 distinct_ports;
};

struct source_stats stats[10000];
int stats_count = 0;


int find_source(__u32 ip)
{
    for (int i=0; i < stats_count; i++){
        if (stats[i].ip == ip){
            return i;
        }
    }
    return -1;
}


__u64 get_time_ns()
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    __u64 total_time = ts.tv_nsec;
    total_time += ts.tv_sec * 1000000000ULL;
    return total_time;
}


int main()
{
    // __u32 id = 309;
    __u32 syn_id = 314;
    __u32 port_id = 315;
    int map = bpf_map_get_fd_by_id(syn_id);
    int pmap= bpf_map_get_fd_by_id(port_id);


    if (map < 0) {
        perror("Failed to open BPF SYN map");
        return 1;
    }

    if (pmap < 0) {
        close(map);
        perror("Failed to open BPF PORT SEEN map");
        return 1;
    }

    printf("Map FD: %d\n", map);

    int first_scan = 1;
    while(1){
        for (int i=0; i < stats_count; i++){
            stats[i].distinct_ports = 0;
        }

        __u32 key;
        __u32 next_key;
        __u64 value;
        __u32 *current_key = NULL;


        
        while (bpf_map_get_next_key(map,current_key,&next_key) == 0){
            int index = find_source(next_key);

            if (bpf_map_lookup_elem(map,&next_key,&value) == 0){            

                if (index < 0 && stats_count < 10000){
                    index = stats_count;
                    stats[index].ip = next_key;
                    stats[index].distinct_ports = 0;
                    //old: stats[stats_count].previous_count = value;
                    if (first_scan == 1) {
                        stats[index].previous_count = value;
                    } else {
                        stats[index].previous_count = 0;
                    }
                    stats_count++;
                }
                if(index >= 0){
                    __u64 rate = value - stats[index].previous_count;
                    char ip_str[INET_ADDRSTRLEN];
                    if (inet_ntop(AF_INET, &next_key, ip_str, sizeof(ip_str))) {
                        printf("IP: %s | SYN: %llu\n",
                            ip_str, (unsigned long long)rate);


                        if(rate > SYN_THRESHOLD){
                            printf("[ALEEEEEEEERT] IP: %s | SYN: %llu\n",
                               ip_str, (unsigned long long)rate);
                        }
                    }


                    
                    stats[index].previous_count = value;
                }

            }

            
            key = next_key;
            current_key = &key;
        }


        struct port_key pkey;
        struct port_key next_pkey;
        __u64 last_seen;
        struct port_key *current_port_key = NULL;

        __u64 now = get_time_ns();
        __u64 age;
        while (bpf_map_get_next_key(pmap, current_port_key, &next_pkey) == 0) {

            if (bpf_map_lookup_elem(pmap, &next_pkey, &last_seen) == 0) {
                char ip_str[INET_ADDRSTRLEN];
                // age = now - last_seen;
                if (last_seen > now) {
                    age = 0;
                } else {
                    age = now - last_seen;
                }

                if (age < WINDOW_NS){
                    int index = find_source(next_pkey.saddr);

                    if(index >= 0){                        
                        stats[index].distinct_ports++;
                    }

                    if (inet_ntop(AF_INET, &next_pkey.saddr, ip_str, sizeof(ip_str))) {
                        // printf("IP: %s | PORT: %u | Last seen: %llu\n",
                        //         ip_str,
                        //         next_pkey.dest_port,
                        //         (unsigned long long)last_seen);
                        // }
                    }
                }


            pkey = next_pkey;
            current_port_key = &pkey;
        }


        for (int i = 0; i < stats_count; i++) {
            char ip_str[INET_ADDRSTRLEN];

            if (inet_ntop(AF_INET, &stats[i].ip, ip_str, sizeof(ip_str))) {

                printf("IP: %s | Distinct Ports: %u\n",
                    ip_str,
                    stats[i].distinct_ports);

                if (stats[i].distinct_ports >= PORT_THRESHOLD) {
                    printf("[PORT SCAN ALERT] IP: %s | Distinct Ports: %u\n",
                        ip_str,
                        stats[i].distinct_ports);
                }
            }
        }
        
        first_scan = 0;
        printf("------------------------\n");
        sleep(1);

    }


    close(map);
    close(pmap);

    return 0;
}