BPF_CLANG ?= clang
BPF_LLVM_STRIP ?= llvm-strip
CFLAGS ?= -O2 -g -Wall -Werror

# Prefer the freshly installed libbpf under /usr/local
PKG_CONFIG_PATH := /usr/local/lib/pkgconfig:$(PKG_CONFIG_PATH)
LIBBPF_CFLAGS := $(shell PKG_CONFIG_PATH=$(PKG_CONFIG_PATH) pkg-config --cflags libbpf 2>/dev/null || echo -I/usr/local/include)
LIBBPF_LIBS   := $(shell PKG_CONFIG_PATH=$(PKG_CONFIG_PATH) pkg-config --libs   libbpf 2>/dev/null || echo -L/usr/local/lib -lbpf -lelf -lz)

BPF_OBJ = bpf/netmon.bpf.o
USR_BIN = usr/netmon

all: $(BPF_OBJ) $(USR_BIN)

$(BPF_OBJ): bpf/netmon.bpf.c
	$(BPF_CLANG) -target bpf -D__TARGET_ARCH_x86 -O2 -g \
		-I/usr/include/$(shell uname -m)-linux-gnu \
		-Iinclude \
		-c $< -o $@
	$(BPF_LLVM_STRIP) -g $@

$(USR_BIN): usr/netmon.c
	$(CC) $(CFLAGS) $(LIBBPF_CFLAGS) -Wl,-rpath,/usr/local/lib -o $@ $< $(LIBBPF_LIBS)

clean:
	rm -f $(BPF_OBJ) $(USR_BIN)
