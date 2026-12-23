---
type: architecture
title: Keyframes and storage
description: What a keyframe holds, how its pages are stored incrementally, how the recording disk is laid out, and how a commit survives a power cut.
tags: [keyframe, checkpoint, storage, persistence, crash-consistency]
verified:
  - by: openwiki/0.11.0
    at: 2026-12-23T21:27:38.085Z
sources:
  - id: openwiki-source-b35ad3fb6f44d3967193f3f7
    resource: repo://include/ab_superblock.h
  - id: openwiki-source-a58b4a9443ad4f8f7b2833b1
    resource: repo://include/core/kfpages.h
  - id: openwiki-source-2da939086ec14f12a3872996
    resource: repo://include/keyframe_store.h
  - id: openwiki-source-d65038cd8c1947cfe8586969
    resource: repo://include/kstate_format.h
  - id: openwiki-source-9e919ba3db8f3c358fa475f3
    resource: repo://include/page_store.h
  - id: openwiki-source-18aa1fea27a5077ea951e6f0
    resource: repo://kernel/core/kstate.c
  - id: openwiki-source-39579f74aa8406c9c0c41833
    resource: repo://kernel/core/main.c
  - id: openwiki-source-baa13e52e1f084f74b81ed5d
    resource: repo://kernel/core/timetravel.c
generated: { by: "claude-code", at: "2026-12-23T21:27:38.085Z" }
---

# Keyframes and storage

A keyframe is the whole machine at one kernel entry. [Replay](record-and-replay.md) starts from
keyframes, and a machine that lost power continues from the newest one. Both uses share one store.

## What a keyframe holds

| Part | What it is | Where |
|---|---|---|
| Kernel state | one blob of sections, one per kernel subsystem | keyframe region |
| Registers | a context record per process, with x87/SSE/AVX state | keyframe region |
| Page manifest | runs of (pid, address, count, first slot) | keyframe region |
| Pages | user memory and file pages, one slot per distinct page | page pool |

Each kernel-state section has its own version and CRC, and there is no fixed limit on processes or
regions. Restore runs the subsystems in the order they registered. A blob with an unknown section, or
without one that a subsystem needs, is refused: a keyframe rebuilds the whole machine or nothing.

To put new kernel state into keyframes, register a subsystem with `kstate_register`
(`include/core/kstate.h`): a save, a restore, and if possible a checksum. Saves must be
deterministic. A subsystem with a checksum becomes a divergence component of its own, so `verify` can
name it.

## Taking one

`tt_on_live_entry` (`kernel/core/timetravel.c`) decides at every live kernel entry. A keyframe is due

- at the machine's first entry;
- when `interval=` timer ticks have passed (default 100, so 100 ms);
- when the epoch dirtied `dirty=` pages (default 8192);
- when a record buffer or the input journal is nearly full.

Taking it marks writable pages copy-on-write and captures registers and kernel state. The pages are
written at a later entry. If the program writes to one first, the fault keeps the old contents. A
pending write is finished before a process exits or its memory map changes, because it reads both.

## Only changed pages are written

A software bit in the page table, `PAGE_KF_KNOWN`, says that a page is unchanged since a reference
keyframe. Taking or restoring a keyframe sets it, and the first write clears it.

- The next keyframe keeps the slots of known pages and writes only the others.
- A known page's checksum is its slot's, so checking memory costs only the pages written since.
- Restore keeps the frames of known pages that the target keyframe also names.

Slots are counted by the manifests that name them. Evicting a keyframe frees only slots no other
retained keyframe uses. The counts live in memory and are rebuilt from the manifests at boot, so
pages written for a keyframe that was never committed are simply free again.

## The disk

```text
label | keyframe store: ring index + N regions | journal ring: N regions | page pool
```

- A keyframe region gets 1/16 of the disk's share per keyframe, between 512 and 4096 sectors. The
  pool gets the rest.
- `keyframes=` (default 16) sets N, the rewind horizon. A disk that already holds a recording keeps
  its own number, unless `fresh` is given.
- Journal E holds the inputs from keyframe E to the next one. It lives in the region paired with E's
  slot, and carries E's number, so a stale journal is never used.
- The label has a layout version. A disk with another version is formatted anew.

The disk is the first IDE drive, else the first AHCI disk, else a RAM disk that is lost at power-off.
See [platforms](../operations/platforms.md).

## What a power cut leaves

Every superblock has two copies, A and B (`include/ab_superblock.h`). A commit writes only the copy
that does not hold the current state, with a sequence number and a CRC. The valid copy with the
highest number counts. A cut in the middle of the sector fails the CRC, and the other copy still names
the previous commit.

A disk flush runs before the superblock is written, so what it names is on the disk, and another
after it. The ring index is only a cache: if it is torn, or disagrees with a region, it is rebuilt
from the regions. If one keyframe's manifest cannot be read at boot, only that keyframe is dropped.

## Resuming

At boot the kernel restores the newest keyframe and continues live from there, as a new timeline. It
refuses a recording whose embedded programs differ from this boot's, and then starts cold. The clocks
go on from the keyframe's time, and a new keyframe is taken at once to record the new clock base.

## Limits

- The pool must hold every distinct page the retained keyframes need. A larger disk helps, or `pool=`
  for the RAM disk.
- Flushes cost time on a real disk. The [cluster simulator](../workflows/cluster-simulation.md) runs
  QEMU with `cache=unsafe`, since its disks are thrown away.

## Tests

`tests/test_page_store.c`, `tests/test_kstate_format.c`, and `tests/test_keyframe_store.c` run on the
host. `tests/test_torn_commit.c` cuts a commit at each sector write, and `tests/qemu/torn_gate.py`
does it to a booted machine. `tests/qemu/scale_gate.sh` checks incremental keyframes with 256 MiB
resident. `scripts/test/qemu_persistence_demo.sh` kills QEMU and resumes, on IDE and AHCI.
