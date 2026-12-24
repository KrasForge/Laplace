# Laplace: a time-traveling debugger built as an operating system.
#
#   make            build the kernel (build/laplace.elf) and its user programs
#   make run        boot it in QEMU (console on stdio, gdb on tcp:1235, MCP on tcp:1236,
#                   recording to build/disk.img; APPEND="run=counter" etc. passes options)
#   make selftest   boot, record the heisenbug, verify the replay, and exit
#   make iso        build a GRUB rescue ISO (build/laplace.iso) for BIOS machines
#   make test       the self-test plus the in-QEMU end-to-end gates
#   make dist       the release tarball (build/dist/laplace-VERSION-x86_64.tar.gz)
#
# Needs gcc, GNU ld, nasm, musl-gcc (musl-tools), and (to boot) qemu-system-x86_64.

NASM    ?= nasm
CC      ?= gcc
LD      ?= ld
OBJCOPY ?= objcopy
QEMU    ?= tools/qemu-tcg-max      # qemu-system-x86_64, with a TCG CPU that does not say QEMU
GRUB_MKRESCUE ?= grub-mkrescue   # needs grub-pc-bin, xorriso, mtools

VERSION := $(shell cat VERSION)

BUILD   := build
KBUILD  := $(BUILD)/kernel
UBUILD  := $(BUILD)/user

# Every image the machine runs is built for the baseline x86-64 ISA, whatever
# the compiler defaults to: QEMU's default CPU (qemu64) has no BMI2 or AVX,
# and a compiler that targets x86-64-v3 emits shlx and the like.
ISA     := -march=x86-64 -mtune=generic

# Kernel: freestanding, no SSE/x87 state (the context switch saves only the
# general registers), -Werror so the bootable build stays green.
KCFLAGS := -m64 $(ISA) -std=gnu11 -O2 -g -ffreestanding -fno-pic -fno-pie -mcmodel=kernel \
           -DLAPLACE_KERNEL -DLAPLACE_VERSION='"$(VERSION)"' \
           -fno-stack-protector -fno-omit-frame-pointer -mno-red-zone \
           -mgeneral-regs-only -fno-tree-loop-distribute-patterns \
           -Wall -Wextra -Werror -Iinclude
KLDFLAGS := -nostdlib -z max-page-size=0x1000 -z noexecstack --no-warn-rwx-segments --build-id=sha1 -T kernel/core/laplace.ld

# The bootable core (#219, #220): boot, memory, processes, the machine engine,
# recording/replay integration, and the debug monitor.
CORE_ASM := kernel/core/boot.asm kernel/core/isr.asm
CORE_C   := kernel/core/main.c kernel/core/cpu.c \
            kernel/core/console.c kernel/core/klib.c kernel/core/mm.c \
            kernel/core/proc.c kernel/core/machine.c kernel/core/timetravel.c \
            kernel/core/monitor.c kernel/core/gdb_target.c kernel/core/kjournal.c kernel/core/fpu.c \
            kernel/core/clock.c kernel/core/det.c kernel/core/linux.c kernel/core/vm.c kernel/core/kstate.c kernel/core/files.c kernel/core/kio.c kernel/core/pctl.c kernel/core/ptrace.c kernel/core/procfs.c kernel/core/ksig.c kernel/core/preempt.c kernel/core/ahci.c kernel/core/bmide.c kernel/core/pmu.c kernel/core/tty.c kernel/core/e1000.c kernel/core/net.c \
            kernel/core/kfpages.c kernel/core/fuzz.c kernel/core/fuzzshm.c kernel/core/sim.c \
            kernel/core/branch.c

# The time-travel and persistence modules (host-tested; see tests/) and their
# kernel adapters.
TT_C := kernel/checkpoint.c kernel/snapshot_store.c kernel/checkpoint_extstate.c \
        kernel/checkpoint_barrier.c kernel/checkpoint_ide.c kernel/checkpoint_ide_boot.c \
        kernel/ide_driver.c kernel/checkpoint_journal.c kernel/journal_capture.c \
        kernel/journal_capture_sync.c kernel/journal_ring.c kernel/keyframe_ring.c \
        kernel/keyframe_store.c kernel/keyframe_store_sync.c kernel/sched_record.c \
        kernel/time_record.c kernel/time_record_sync.c kernel/entropy_record.c \
        kernel/entropy_record_sync.c kernel/replay_engine.c kernel/replay_engine_sync.c \
        kernel/replay_driver.c kernel/replay_driver_sync.c kernel/divergence.c \
        kernel/divergence_sync.c kernel/divergence_scan.c kernel/divergence_scan_sync.c \
        kernel/rewind.c kernel/rewind_sync.c kernel/reverse.c kernel/reverse_sync.c \
        kernel/revbreak.c kernel/revbreak_sync.c kernel/gdbstub.c kernel/gdbstub_sync.c \
        kernel/gdb_serial.c kernel/mcp.c kernel/mcp_sync.c kernel/mcp_server.c \
        kernel/kstate_format.c kernel/page_store.c kernel/memfs.c kernel/iorec.c kernel/pmatch.c kernel/insn.c kernel/insn_access.c kernel/fuzz_proto.c kernel/simplan.c kernel/vdisk.c

KERNEL_C    := $(CORE_C) $(TT_C)
KERNEL_OBJS := $(patsubst %.asm,$(KBUILD)/%.o,$(CORE_ASM)) \
               $(patsubst %.c,$(KBUILD)/%.o,$(KERNEL_C)) \
               $(KBUILD)/kernel/core/user_images.o

# User programs (#220, #230, #231): ring-3 ELF images embedded in the kernel.
USER_PROGS := heisenbug noise counter hello tscprobe rdrandleak fpuprobe
USER_ELFS  := $(patsubst %,$(UBUILD)/%.elf,$(USER_PROGS))

# Linux programs (#238): plain C built against musl, unmodified.
MUSL_CC     ?= musl-gcc
LINUX_PROGS := hello sysprobe vmprobe bigmem fileprobe inputprobe sleeper forkexec sigprobe spinner threads benchcpu benchalloc pipeline httpd netloop wiped antidebug loaders fuzzhttp fuzzmaze aba corrupt ledger lease fuzztlv fuzzrace fsledger
LINUX_ELFS  := $(patsubst %,$(UBUILD)/musl_%.elf,$(LINUX_PROGS))
UCFLAGS := -m64 $(ISA) -std=gnu11 -O2 -g -ffreestanding -fno-pic -fno-pie \
           -fno-stack-protector -fno-omit-frame-pointer \
           -fno-tree-loop-distribute-patterns -Wall -Wextra -Werror \
           -Iinclude -Iuser/laplace
ULDFLAGS := -nostdlib -static -z max-page-size=0x1000 -z noexecstack --build-id=sha1 \
            -T user/laplace/user.ld

.PHONY: all kernel user run selftest test iso dist dist-test clean afl-proxy

all: kernel $(BUILD)/rootfs.cpio

kernel: $(BUILD)/laplace.elf
user: $(USER_ELFS)

$(BUILD)/laplace.elf: $(KERNEL_OBJS) kernel/core/laplace.ld
	$(LD) $(KLDFLAGS) -o $@ $(KERNEL_OBJS)

# The vDSO every Linux program gets: one segment of at most two pages.
$(UBUILD)/vdso.elf: user/vdso/vdso.c user/vdso/vdso.ld
	@mkdir -p $(dir $@)
	$(CC) -m64 $(ISA) -O2 -fPIC -ffreestanding -fno-builtin -fno-stack-protector -fcf-protection=none \
	    -fasynchronous-unwind-tables -Wall -Wextra -Werror -nostdlib -shared -s \
	    -Wl,-soname=linux-vdso.so.1 -Wl,--hash-style=both -Wl,-Bsymbolic -Wl,--eh-frame-hdr -Wl,--build-id=sha1 \
	    -Wl,-z,noexecstack -Wl,-T,user/vdso/vdso.ld -o $@ $<

$(KBUILD)/kernel/core/user_images.o: kernel/core/user_images.asm $(USER_ELFS) $(LINUX_ELFS) $(UBUILD)/vdso.elf
	@mkdir -p $(dir $@)
	$(NASM) -f elf64 -o $@ $<

$(UBUILD)/%.elf: user/laplace/%.c user/laplace/ulib.h include/laplace/syscalls.h user/laplace/user.ld
	@mkdir -p $(dir $@)
	$(CC) $(UCFLAGS) -c $< -o $(UBUILD)/$*.o
	$(LD) $(ULDFLAGS) -o $@ $(UBUILD)/$*.o

# Fuzz targets (#269): built with coverage instrumentation and the shim in
# user/fuzzcov/, which is not instrumented itself.
COV_FLAGS := -fsanitize-coverage=trace-pc

$(UBUILD)/laplace_cov.o: user/fuzzcov/laplace_cov.c user/fuzzcov/laplace_cov.h
	@mkdir -p $(dir $@)
	$(CC) $(UCFLAGS) -c $< -o $@

$(UBUILD)/heisenbug.elf: user/laplace/heisenbug.c user/laplace/ulib.h include/laplace/syscalls.h \
                         include/laplace/fuzz.h user/laplace/user.ld $(UBUILD)/laplace_cov.o
	$(CC) $(UCFLAGS) $(COV_FLAGS) -c $< -o $(UBUILD)/heisenbug.o
	$(LD) $(ULDFLAGS) -o $@ $(UBUILD)/heisenbug.o $(UBUILD)/laplace_cov.o

$(UBUILD)/musl_laplace_cov.o: user/fuzzcov/laplace_cov.c user/fuzzcov/laplace_cov.h
	@mkdir -p $(dir $@)
	$(MUSL_CC) $(ISA) -O2 -fno-stack-protector -c $< -o $@

$(UBUILD)/musl_fuzzmaze.elf: user/linux/fuzzmaze.c $(UBUILD)/musl_laplace_cov.o
	@mkdir -p $(dir $@)
	$(MUSL_CC) $(ISA) -static -O2 -g $(COV_FLAGS) -c $< -o $(UBUILD)/musl_fuzzmaze.o
	$(MUSL_CC) $(ISA) -static -Wl,--build-id=sha1 -o $@ $(UBUILD)/musl_fuzzmaze.o $(UBUILD)/musl_laplace_cov.o

$(UBUILD)/musl_fuzztlv.elf: user/linux/fuzztlv.c $(UBUILD)/musl_laplace_cov.o
	@mkdir -p $(dir $@)
	$(MUSL_CC) $(ISA) -static -O2 -g $(COV_FLAGS) -c $< -o $(UBUILD)/musl_fuzztlv.o
	$(MUSL_CC) $(ISA) -static -o $@ $(UBUILD)/musl_fuzztlv.o $(UBUILD)/musl_laplace_cov.o

$(UBUILD)/musl_fuzzrace.elf: user/linux/fuzzrace.c $(UBUILD)/musl_laplace_cov.o
	@mkdir -p $(dir $@)
	$(MUSL_CC) $(ISA) -static -O2 -g $(COV_FLAGS) -c $< -o $(UBUILD)/musl_fuzzrace.o
	$(MUSL_CC) $(ISA) -static -o $@ $(UBUILD)/musl_fuzzrace.o $(UBUILD)/musl_laplace_cov.o -lpthread

# The AFL++ proxy (#270), a host program.
$(BUILD)/laplace-afl-proxy: tools/laplace-afl-proxy/laplace-afl-proxy.c kernel/fuzz_proto.c include/fuzz_proto.h
	@mkdir -p $(dir $@)
	gcc -O2 -Wall -Wextra -iquote include -o $@ tools/laplace-afl-proxy/laplace-afl-proxy.c kernel/fuzz_proto.c

afl-proxy: $(BUILD)/laplace-afl-proxy

$(UBUILD)/musl_%.elf: user/linux/%.c
	@mkdir -p $(dir $@)
	$(MUSL_CC) $(ISA) -static -O2 -g -Wl,--build-id=sha1 -o $@ $<

# The boot banner names the version.
$(KBUILD)/kernel/core/main.o: VERSION

$(KBUILD)/%.o: %.c
	@mkdir -p $(dir $@)
	$(CC) $(KCFLAGS) -MMD -MP -c $< -o $@

$(KBUILD)/%.o: %.asm
	@mkdir -p $(dir $@)
	$(NASM) -f elf64 -g -F dwarf -o $@ $<

# The machine's disk: keyframes and journals live here and survive reboots.
DISK       ?= $(BUILD)/disk.img
# Sparse; the page pool gets what the keyframe regions leave (#244).
DISK_SIZE  ?= 1G
GDB_PORT   ?= 1235
MCP_PORT   ?= 1236
APPEND     ?=
QEMU_FLAGS ?= -m 256M -display none -no-reboot

$(DISK):
	@mkdir -p $(dir $@)
	truncate -s $(DISK_SIZE) $@

# Console on stdio; gdb (COM2) and MCP (COM3) on TCP. Attach with
#   gdb build/user/heisenbug.elf -ex 'target remote :$(GDB_PORT)'
#   tools/laplace-mcp --port $(MCP_PORT)
# The filesystem's seed image (#247): rootfs/, packed deterministically.
$(BUILD)/rootfs.cpio: tools/mkcpio.py $(shell find rootfs)
	@mkdir -p $(dir $@)
	python3 tools/mkcpio.py rootfs $@

# The machine's e1000 on QEMU's user-mode network; guest port 8080 is
# forwarded to the host's (#253).
NET_FLAGS ?= -nic user,model=e1000,hostfwd=tcp:127.0.0.1:$(HTTP_PORT)-:8080
HTTP_PORT ?= 8080

run: kernel $(DISK) $(BUILD)/rootfs.cpio
	$(QEMU) $(QEMU_FLAGS) -kernel $(BUILD)/laplace.elf -initrd $(BUILD)/rootfs.cpio -append "$(APPEND)" \
	    -drive file=$(DISK),format=raw,if=ide,index=0 $(NET_FLAGS) \
	    -serial mon:stdio -serial tcp:127.0.0.1:$(GDB_PORT),server,nowait,nodelay \
	    -serial tcp:127.0.0.1:$(MCP_PORT),server,nowait,nodelay

# Record the heisenbug until it fires, then verify every retained epoch
# byte-exact, check that a perturbed replay is caught, and find the clobbering
# store backward. QEMU exits 1 on success (isa-debug-exit), 3 on failure.
SELFTEST_TIMEOUT ?= 600

selftest: kernel
	@timeout $(SELFTEST_TIMEOUT) $(QEMU) $(QEMU_FLAGS) -device isa-debug-exit,iobase=0xf4,iosize=0x04 \
	    -kernel $(BUILD)/laplace.elf -append "selftest exit" \
	    -serial stdio -serial null -serial null; \
	 status=$$?; [ $$status -ne 124 ] || echo "selftest: no result after $(SELFTEST_TIMEOUT) s"; \
	 [ $$status -eq 1 ] || { echo "selftest failed (status $$status)"; exit 1; }

# Everything CI runs: host unit tests are in .github/workflows/laplace.yml;
# these are the booted-kernel gates.
test: all selftest
	bash tests/qemu/determinism_gate.sh
	bash tests/qemu/fpu_gate.sh
	bash tests/qemu/linux_gate.sh
	bash tests/qemu/loader_gate.sh
	bash tests/qemu/vm_gate.sh
	bash tests/qemu/scale_gate.sh
	bash tests/qemu/files_gate.sh
	bash tests/qemu/input_gate.sh
	bash tests/qemu/sleep_gate.sh
	bash tests/qemu/proc_gate.sh
	bash tests/qemu/signal_gate.sh
	bash tests/qemu/preempt_gate.sh
	bash tests/qemu/threads_gate.sh
	bash tests/qemu/fuzz_gate.sh
	python3 tests/qemu/fuzz_shm_gate.py
	python3 tests/qemu/fuzz_driver_gate.py
	bash tests/qemu/fuzz_backends_gate.sh
	bash tests/qemu/powercut_gate.sh
	python3 tests/qemu/console_gate.py
	python3 tests/qemu/net_gate.py
	python3 tests/qemu/targets_gate.py
	python3 tests/qemu/antidebug_gate.py
	python3 tests/qemu/loaders_gate.py
	python3 tests/qemu/go_gate.py
	python3 tests/qemu/dynamic_gate.py
	python3 tests/qemu/torn_gate.py
	python3 tests/qemu/bundle_gate.py
	python3 tests/qemu/seed_gate.py
	python3 tests/qemu/lastwrite_gate.py
	python3 tests/qemu/runtimes_gate.py
	python3 tests/qemu/fuzz_native_gate.py
	python3 tests/qemu/sim_gate.py
	python3 tests/qemu/transcript_gate.py
	python3 tests/qemu/multiverse_gate.py
	python3 tests/qemu/timetravel_e2e.py
	bash scripts/test/qemu_persistence_demo.sh
	LAPLACE_DISK=ahci bash scripts/test/qemu_persistence_demo.sh

iso: kernel
	@mkdir -p $(BUILD)/iso/boot/grub
	cp $(BUILD)/laplace.elf $(BUILD)/iso/boot/laplace.elf
	printf 'set timeout=0\nset default=0\nmenuentry "Laplace" {\n  multiboot /boot/laplace.elf\n  boot\n}\n' > $(BUILD)/iso/boot/grub/grub.cfg
	$(GRUB_MKRESCUE) -o $(BUILD)/laplace.iso $(BUILD)/iso

# The release: build/dist/laplace-$(VERSION)-x86_64.tar.gz, the ISO, and
# SHA256SUMS; `make dist-test` boots the tarball unpacked elsewhere.
dist:
	bash scripts/build/dist.sh

dist-test: dist
	bash tests/release/smoke.sh $(BUILD)/dist/laplace-$(VERSION)-x86_64.tar.gz

clean:
	rm -rf $(BUILD)

-include $(shell find $(KBUILD) -name '*.d' 2>/dev/null)
