---
type: operations
title: Platforms and boot options
description: Where Laplace runs, which CPU the guest needs, what a performance counter changes, which disks it records to, and the kernel options.
tags: [qemu, kvm, tcg, cpu, pmu, disk, boot-options]
verified:
  - by: openwiki/0.11.0
    at: 2026-12-23T21:27:38.085Z
sources:
  - id: openwiki-source-d7c0be05dde21e915cf30d6f
    resource: repo://include/core/ahci.h
  - id: openwiki-source-cae8e6e52fbe2b4bc2ae2985
    resource: repo://include/core/bmide.h
  - id: openwiki-source-8bae4f3697f9404814c3b260
    resource: repo://include/core/pmu.h
  - id: openwiki-source-567836cd2a3a08f27706ebec
    resource: repo://kernel/core/cpu.c
  - id: openwiki-source-39579f74aa8406c9c0c41833
    resource: repo://kernel/core/main.c
  - id: openwiki-source-02bed37b956f5b3c23229473
    resource: repo://tools/laplace-run
  - id: openwiki-source-e1eafe5a3fcc8052f6f00a9f
    resource: repo://tools/qemu-tcg-max
generated: { by: "claude-code", at: "2026-12-23T21:27:38.085Z" }
---

# Platforms and boot options

Laplace runs in QEMU, with or without KVM. It is a Multiboot kernel, so GRUB can start it too:
`make iso` makes a BIOS image. The gates run in QEMU only.

## Starting it

| Command | When |
|---|---|
| `make run` | in the source tree; `APPEND="..."` for kernel options |
| `tools/laplace-run [options] [kernel options]` | in the tree or a release, without `make` |

`laplace-run` keeps the recording in `laplace-disk.img`. The next start resumes it, unless you say
`fresh` or name another `--disk`. `GDB_PORT`, `MCP_PORT`, and `HTTP_PORT` change the host ports.

**The gdb and MCP ports have no access control.** They listen on loopback. For another machine, use
[the gateway](../integrations/mcp-server.md#from-another-machine).

## KVM or TCG

- **TCG** (QEMU's emulator) needs nothing and works everywhere. It is slower.
- **KVM** (`--kvm`) is much faster. Fuzzing, seeds, and cluster runs are meant for it.

The tests take the accelerator from the environment: `QEMU_ACCEL=kvm`. `QEMU=` names another QEMU.

## Which CPU the guest needs

The kernel is built for plain x86-64 and boots on any CPU model. Programs may need more. A program
built on a distribution compiled for x86-64-v3 uses BMI2 and AVX2, and QEMU's default CPU has neither.

So `laplace-run` and `tools/qemu-tcg-max` start TCG guests with QEMU's `max` CPU, with changes:

- It names itself an AMD EPYC 7763 and shows no hypervisor. Programs that look for a virtual machine
  read `cpuid`, and TCG cannot make that trap.
- It has no `rdrand`, `rdseed`, or `rdpid`. These cannot be trapped and would not replay.

Under KVM the guest gets the host's CPU. There a program can still execute `rdrand`. A replay then
differs, and `verify` names the instruction.

`cpuid` is answered from a recorded table where the CPU supports faulting on it. The boot log says so
if programs can see the hypervisor.

## Performance counters

At boot the kernel tests whether a branch counter counts exactly. If so, replays use it:

| | Without | With |
|---|---|---|
| replay of a preempted hot loop | a trap or two per iteration | close to the recorded speed |
| finding a store in a long segment | single steps | runs to shortly before it |

Positions are the same either way. TCG and GitHub's runners give the guest no counter. Under KVM the
host must pass its PMU to the guest. `nopmu` ignores it. See
[the measurements](../testing/gates-and-ci.md#with-a-branch-counter).

## KVM inside another hypervisor

On some Intel CPUs, nested KVM sometimes brings back old debug registers. The kernel notices and
replays again. [Record and replay](../architecture/record-and-replay.md#lost-breakpoints-under-nested-kvm)
says how. Such hosts replay more slowly. What still fails after
the last try is reported as a divergence.

## Disks

The first of these is used:

1. the first IDE disk, by DMA if its controller can, else through the data port;
2. the first SATA disk behind an AHCI controller;
3. a RAM disk of `pool=` MiB, lost at power-off.

The disk is formatted if it holds no recording of this version. **Never attach a disk with data you
want to keep.**

## Kernel options

The comment at the top of `kernel/core/main.c` lists all options, and the README has a table. The ones
you are most likely to need:

| Option | |
|---|---|
| `run=a,b` | programs to start, with arguments: `run="/bin/lua /t.lua"` |
| `env="A=1 B=2"` | environment of the Linux programs |
| `fresh` | ignore the recording on the disk |
| `interval=N`, `keyframes=N` | a keyframe every N ms; keep N of them (2 to 64) |
| `noaslr` | the same addresses every time |
| `selftest exit` | verify the recording, then leave QEMU with the result |
| `inspect` | open the recording on the disk without running on |
| `sched_seed=S` | a [seeded run](../workflows/schedule-seeds.md) |
| `nodes sim_seed=S` | a [simulated cluster](../workflows/cluster-simulation.md) |

With `exit`, QEMU's status is 1 for success and 3 for failure. `laplace-run` makes 0 and 1 of them.
