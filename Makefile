CLANG = clang
BPF_CFLAGS = -O2 -g -target bpf -I/usr/include/x86_64-linux-gnu

BPF_SRC = src/xdp_prog_kern.c
BPF_OBJ = xdp_prog_kern.o

all: $(BPF_OBJ)

$(BPF_OBJ): $(BPF_SRC)
	$(CLANG) $(BPF_CFLAGS) -c $(BPF_SRC) -o $(BPF_OBJ)

clean:
	rm -f $(BPF_OBJ)

.PHONY: all clean