# Build the BPF programs in bpf/ into build/.
#
#   make         build build/counter.bpf.o and build/xdp_lb.bpf.o
#   make clean   delete build/

CLANG   ?= clang
BPFTOOL ?= bpftool
BUILD   := build

# -O2         the verifier cannot follow unoptimised BPF code
# -g          emit BTF type info, so bpftool can decode maps
# -target bpf produce BPF bytecode instead of x86 machine code
CFLAGS := -O2 -g -Wall -target bpf -I$(BUILD)

# all and clean are command names, not files
.PHONY: all clean

all: $(BUILD)/counter.bpf.o $(BUILD)/xdp_lb.bpf.o

# Every type of the running kernel, dumped from its BTF. Replaces kernel headers.
$(BUILD)/vmlinux.h:
	mkdir -p $(BUILD)
	$(BPFTOOL) btf dump file /sys/kernel/btf/vmlinux format c > $@

# $< is the first dependency (the .c file), $@ is the target (the .o file)
$(BUILD)/%.bpf.o: bpf/%.bpf.c $(BUILD)/vmlinux.h
	$(CLANG) $(CFLAGS) -c $< -o $@

clean:
	rm -rf $(BUILD)
