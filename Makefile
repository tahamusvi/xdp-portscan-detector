CLANG = clang
BPF_CFLAGS = -O2 -g -target bpf -I/usr/include/x86_64-linux-gnu

BPF_SRC = src/xdp_prog_kern.c
BPF_OBJ = xdp_prog_kern.o

CC = gcc
USER_CFLAGS = -O2 -Wall
USER_LIBS = -lbpf

USER_SRC = src/xdp_prog_user.c
USER_BIN = xdp_prog_user

all: $(BPF_OBJ) $(USER_BIN)

$(BPF_OBJ): $(BPF_SRC)
	$(CLANG) $(BPF_CFLAGS) -c $(BPF_SRC) -o $(BPF_OBJ)

$(USER_BIN): $(USER_SRC)
	$(CC) $(USER_CFLAGS) $(USER_SRC) -o $(USER_BIN) $(USER_LIBS)

clean:
	rm -f $(BPF_OBJ) $(USER_BIN)

.PHONY: all clean