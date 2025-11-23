# Top-level Makefile for inflight-net (C1 slice)
LIBBPF_DIR := external/libbpf
LIBBPF_BUILD := $(LIBBPF_DIR)/src/build
INCLUDE_DIR := include
BPF_DIR := bpf
USER_DIR := userspace
DIST_DIR := dist

# NOTE: add -I. so "bpf/xxx.skel.h" resolves from project root
CFLAGS_USER := -O2 -g -Wall -Wextra -I. -I$(LIBBPF_BUILD)/usr/include -I$(INCLUDE_DIR)
LDFLAGS_USER := $(LIBBPF_BUILD)/usr/lib64/libbpf.a -lelf -lz
BPF_CFLAGS := -O2 -g -target bpf -D__TARGET_ARCH_x86 -I$(INCLUDE_DIR) -I$(LIBBPF_BUILD)/usr/include

.PHONY: all libbpf headers clean distclean tree

all: tree libbpf headers dist/reason_dump

tree:
	@echo "Project layout:"
	@find . -maxdepth 2 -type d | sort

libbpf:
	$(MAKE) -C $(LIBBPF_DIR)/src BUILD_STATIC_ONLY=1 OBJDIR=./build DESTDIR=./build install

headers: $(INCLUDE_DIR)/vmlinux.h
	@echo "vmlinux.h present"

# Build eBPF object
$(BPF_DIR)/kfree_reason.bpf.o: $(BPF_DIR)/kfree_reason.bpf.c $(INCLUDE_DIR)/vmlinux.h
	clang $(BPF_CFLAGS) -c $< -o $@

# Generate skeleton from bpf.o
$(BPF_DIR)/kfree_reason.skel.h: $(BPF_DIR)/kfree_reason.bpf.o
	bpftool gen skeleton $< > $@

# Build userspace binary
dist/reason_dump: $(USER_DIR)/reason_dump.c $(BPF_DIR)/kfree_reason.skel.h
	mkdir -p $(DIST_DIR)
	clang $(CFLAGS_USER) $< -o $@ $(LDFLAGS_USER)

clean:
	@rm -rf $(DIST_DIR) $(BPF_DIR)/*.o $(BPF_DIR)/*.skel.h

distclean: clean
	@rm -rf $(LIBBPF_DIR)/src/build

# Build TC ingress eBPF object
$(BPF_DIR)/tc_ingress.bpf.o: $(BPF_DIR)/tc_ingress.bpf.c $(INCLUDE_DIR)/vmlinux.h
	clang $(BPF_CFLAGS) -c $< -o $@

# Build TCP retrans eBPF object
$(BPF_DIR)/tcp_retrans.bpf.o: $(BPF_DIR)/tcp_retrans.bpf.c $(INCLUDE_DIR)/vmlinux.h
	clang $(BPF_CFLAGS) -c $< -o $@

# Generate skeleton
$(BPF_DIR)/tcp_retrans.skel.h: $(BPF_DIR)/tcp_retrans.bpf.o
	bpftool gen skeleton $< > $@

# Userspace binary
dist/tcp_retx_dump: $(USER_DIR)/tcp_retx_dump.c $(BPF_DIR)/tcp_retrans.skel.h
	mkdir -p $(DIST_DIR)
	clang $(CFLAGS_USER) $< -o $@ $(LDFLAGS_USER)

# Combined CLI metrics dumper
dist/metrics_dump: $(USER_DIR)/metrics_dump.c $(BPF_DIR)/tcp_retrans.skel.h
	mkdir -p $(DIST_DIR)
	clang $(CFLAGS_USER) $< -o $@ $(LDFLAGS_USER)

# Prometheus HTTP exporter
dist/metrics_http: $(USER_DIR)/metrics_http.c $(BPF_DIR)/tcp_retrans.skel.h
	mkdir -p $(DIST_DIR)
	clang $(CFLAGS_USER) $< -o $@ $(LDFLAGS_USER)

dist/metrics_http2: $(USER_DIR)/metrics_http2.c $(BPF_DIR)/tcp_retrans.skel.h $(BPF_DIR)/kfree_reason.skel.h
	mkdir -p $(DIST_DIR)
	clang $(CFLAGS_USER) $< -o $@ $(LDFLAGS_USER)

# Flow top printer
dist/flow_top: $(USER_DIR)/flow_top.c
	mkdir -p $(DIST_DIR)
	clang $(CFLAGS_USER) $< -o $@ $(LDFLAGS_USER)

dist/flows_http: $(USER_DIR)/flows_http.c
	mkdir -p $(DIST_DIR)
	clang $(CFLAGS_USER) $< -o $@ $(LDFLAGS_USER)

dist/reasons_http: $(USER_DIR)/reasons_http.c
	mkdir -p $(DIST_DIR)
	clang $(CFLAGS_USER) $< -o $@ $(LDFLAGS_USER)

dist/pin_tcp_retx: userspace/pin_tcp_retx.c bpf/tcp_retrans.skel.h
	mkdir -p dist
	clang $(CFLAGS_USER) userspace/pin_tcp_retx.c -o dist/pin_tcp_retx $(LDFLAGS_USER)

dist/pin_tcp_retx: $(USER_DIR)/pin_tcp_retx.c $(BPF_DIR)/tcp_retrans.skel.h
	mkdir -p $(DIST_DIR)
	clang $(CFLAGS_USER) $< -o $@ $(LDFLAGS_USER)
