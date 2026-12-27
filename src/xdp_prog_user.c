#include <stdio.h>
#include <bpf/bpf.h>
#include <unistd.h>

int main()
{
    __u32 id = 309;
    int map = bpf_map_get_fd_by_id(id);

    if (map < 0) {
        perror("Failed to open BPF map");
        return 1;
    }

    printf("Map FD: %d\n", map);

    close(map);

    return 0;
}