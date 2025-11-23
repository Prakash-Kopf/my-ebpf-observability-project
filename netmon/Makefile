# -------- NetMon Makefile (full) --------

CLANG   ?= clang
CC      ?= cc

BPF_CFLAGS = -target bpf -D__TARGET_ARCH_x86 -O2 -g \
             -I/usr/include/x86_64-linux-gnu -Iinclude

USR_CFLAGS = -O2 -g -Wall -Werror -I/usr/local/include -Iinclude
USR_LDFLAGS = -Wl,-rpath,/usr/local/lib
USR_LDLIBS  = -L/usr/local/lib -lbpf

BPF_OBJ = bpf/netmon.bpf.o
USR_BIN = usr/netmon usr/exporter

.PHONY: all clean install uninstall

all: $(BPF_OBJ) $(USR_BIN)

# Ensure output dirs exist
bpf:
	mkdir -p bpf

usr:
	mkdir -p usr

# Build eBPF object
$(BPF_OBJ): bpf/netmon.bpf.c include/vmlinux.h include/netmon.h | bpf
	$(CLANG) $(BPF_CFLAGS) -c $< -o $@
	llvm-strip -g $@

# Build userspace agent
usr/netmon: usr/netmon.c include/netmon.h | usr
	$(CC) $(USR_CFLAGS) $(USR_LDFLAGS) -o $@ $< $(USR_LDLIBS)

# Build exporter
usr/exporter: usr/exporter.c include/netmon.h | usr
	$(CC) $(USR_CFLAGS) $(USR_LDFLAGS) -o $@ $< $(USR_LDLIBS)

clean:
	rm -f $(BPF_OBJ) usr/netmon usr/exporter

# -------- Install to system + systemd units --------
PREFIX  ?= /usr/local
BINDIR  ?= $(PREFIX)/bin
UNITDIR ?= /etc/systemd/system
CURPWD  := $(shell pwd)

install: all
	install -d $(BINDIR)
	install -m 0755 usr/netmon $(BINDIR)/netmon
	install -m 0755 usr/exporter $(BINDIR)/netmon-exporter
	install -d $(UNITDIR)
	# netmon.service (keeps WorkingDirectory at repo for bpf/netmon.bpf.o)
	printf '%s\n' \
'[Unit]' \
'Description=eBPF NetMon Agent (attach TC + fentry and pin maps)' \
'After=network-online.target' \
'Wants=network-online.target' \
'' \
'[Service]' \
'Type=simple' \
'User=root' \
'WorkingDirectory=$(CURPWD)' \
'ExecStart=$(BINDIR)/netmon' \
'Restart=always' \
'RestartSec=2' \
'' \
'[Install]' \
'WantedBy=multi-user.target' > $(UNITDIR)/netmon.service
	# netmon-exporter.service
	printf '%s\n' \
'[Unit]' \
'Description=eBPF NetMon Prometheus Exporter' \
'After=netmon.service' \
'' \
'[Service]' \
'Type=simple' \
'User=root' \
'WorkingDirectory=$(CURPWD)' \
'ExecStart=$(BINDIR)/netmon-exporter --port 9108' \
'Restart=always' \
'RestartSec=2' \
'' \
'[Install]' \
'WantedBy=multi-user.target' > $(UNITDIR)/netmon-exporter.service
	systemctl daemon-reload
	systemctl enable --now netmon.service netmon-exporter.service

uninstall:
	- systemctl disable --now netmon.service netmon-exporter.service
	- rm -f $(UNITDIR)/netmon.service $(UNITDIR)/netmon-exporter.service
	- rm -f $(BINDIR)/netmon $(BINDIR)/netmon-exporter
	systemctl daemon-reload
# -----------------------------------------
