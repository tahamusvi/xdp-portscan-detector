#include <stdio.h>
#include <bpf/bpf.h>
#include <unistd.h>

/*
convert to ip 
*/
#include <arpa/inet.h>


int main()
{
    __u32 id = 309;
    int map = bpf_map_get_fd_by_id(id);

    if (map < 0) {
        perror("Failed to open BPF map");
        return 1;
    }

    printf("Map FD: %d\n", map);


    __u32 key;
    __u64 value;

    

    if (bpf_map_get_next_key(map,NULL,&key) == 0){
        
        if (bpf_map_lookup_elem(map,&key,&value) == 0){
            char ip_str[INET_ADDRSTRLEN];

            if (inet_ntop(AF_INET, &key, ip_str, sizeof(ip_str))) {
            printf("IP: %s | SYN: %llu\n",
                   ip_str, (unsigned long long)value);
            }
        }
    }


    close(map);

    return 0;
}