# Evil Bit (RFC 3514) eBPF Tools
# Requires: clang, bpftool, libbpf-dev, libelf-dev, zlib

CLANG   ?= clang
CC      ?= gcc
BPFTOOL ?= bpftool

ARCH := $(shell uname -m | sed 's/x86_64/x86/' | sed 's/aarch64/arm64/')

# BPF_INCLUDE/BPF_LIB can be set by shell.nix or overridden
BPF_CFLAGS := -g -O2 -target bpf -D__TARGET_ARCH_$(ARCH) -I. $(if $(BPF_INCLUDE),-I$(BPF_INCLUDE))
CFLAGS     := -g -O2 -Wall -I. $(if $(BPF_INCLUDE),-I$(BPF_INCLUDE))
LDFLAGS    := $(if $(BPF_LIB),-L$(BPF_LIB))
LDLIBS     := -lbpf -lelf -lz

TARGETS := evil-set/evil-set evil-filter/evil-filter

.PHONY: all clean dist test setup reset

all: $(TARGETS)

# --- vmlinux.h (generated from running kernel BTF) ---

vmlinux.h:
	$(BPFTOOL) btf dump file /sys/kernel/btf/vmlinux format c > $@

# --- evil-set (TC egress — sets the evil bit) ---

evil-set/evil_set.bpf.o: evil-set/evil_set.bpf.c vmlinux.h common/evil_bit.h
	$(CLANG) $(BPF_CFLAGS) -c $< -o $@

evil-set/evil_set.skel.h: evil-set/evil_set.bpf.o
	$(BPFTOOL) gen skeleton $< > $@

evil-set/evil-set: evil-set/evil_set.c evil-set/evil_set.skel.h common/evil_bit.h
	$(CC) $(CFLAGS) -Ievil-set $< -o $@ $(LDFLAGS) $(LDLIBS)

# --- evil-filter (XDP — drops evil packets) ---

evil-filter/evil_filter.bpf.o: evil-filter/evil_filter.bpf.c vmlinux.h common/evil_bit.h
	$(CLANG) $(BPF_CFLAGS) -c $< -o $@

evil-filter/evil_filter.skel.h: evil-filter/evil_filter.bpf.o
	$(BPFTOOL) gen skeleton $< > $@

evil-filter/evil-filter: evil-filter/evil_filter.c evil-filter/evil_filter.skel.h common/evil_bit.h
	$(CC) $(CFLAGS) -Ievil-filter $< -o $@ $(LDFLAGS) $(LDLIBS)

# --- Incus VM workflow ---

setup:
	./setup.sh

reset:
	incus image delete evil-bit-dev 2>/dev/null || true
	./setup.sh

dist:
	./build.sh

test: dist
	@failed=0; \
	for t in test/*.sh; do \
		echo "=== Running $$t ==="; \
		if $$t; then \
			echo "=== $$t: OK ==="; \
		else \
			echo "=== $$t: FAILED ==="; \
			failed=1; \
		fi; \
		echo; \
	done; \
	if [ $$failed -eq 1 ]; then exit 1; fi

# --- clean ---

clean:
	rm -f vmlinux.h
	rm -f evil-set/evil_set.bpf.o evil-set/evil_set.skel.h evil-set/evil-set
	rm -f evil-filter/evil_filter.bpf.o evil-filter/evil_filter.skel.h evil-filter/evil-filter
	rm -rf dist
