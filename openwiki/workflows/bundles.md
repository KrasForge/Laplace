---
type: workflow
title: Recording bundles
description: Pack a recording into one checked file, verify it, and open it for debugging on another computer.
tags: [bundle, recording, sharing, verification]
verified:
  - by: openwiki/0.11.0
    at: 2026-12-24T00:07:57.960Z
sources:
  - id: openwiki-source-4cafadc5b53d95bb3a4e74cc
    resource: repo://kernel/core/net.c
  - id: openwiki-source-06aa1c7b2d9e4733083ddfad
    resource: repo://tools/laplace_bundle.py
  - id: openwiki-source-dd7966980b5ee9da6bb26dba
    resource: repo://tools/laplace_fuzz_proto.py
  - id: openwiki-source-0788b57aab255742ab83e257
    resource: repo://tools/laplace_mcp_host.py
  - id: openwiki-source-bb7a2595a71300bc3e17def6
    resource: repo://tools/laplace-bundle
generated: { by: "claude-code", at: "2026-12-24T00:07:57.960Z" }
---

# Recording bundles

A bundle, `NAME.laplace`, is one file with a recording and everything needed to replay it somewhere
else.

```sh
tools/laplace-bundle pack --disk disk.img -o race.laplace --program build/user/heisenbug.elf
tools/laplace-bundle info race.laplace
tools/laplace-bundle verify race.laplace --times 10
tools/laplace-bundle open race.laplace        # gdb on 127.0.0.1:1235, MCP on :1236
```

An agent opens one with the tool `load_bundle` of the [MCP server](../integrations/mcp-server.md).
[`laplace-fuzz`](fuzzing.md) and [`laplace-sim`](cluster-simulation.md) write what they find as
bundles.

## What is inside

It is a zip archive with these members and no others:

| Member | |
|---|---|
| `manifest.json` | the SHA-256 of every part, build IDs, the machine's memory and accelerator, and the replay verdict (`schemas/laplace.bundle-v1.json`) |
| `laplace.elf` | the kernel that recorded; a replay needs the same one |
| `disk.sparse` | the recording's disk without its holes |
| `seed.cpio` | the filesystem's seed image, if there was one |
| `programs/NAME` | programs with their debug information, for gdb |

Members carry no times or owners, so the same parts give the same bytes.

## Packing refuses bad recordings

`pack` first replays the recording from a cold boot and refuses one that is not byte-exact.
`--no-verify` packs it anyway, and the manifest then says `"verify": null`. The file is written under a
temporary name and renamed when it is complete.

`verify` checks every hash, then replays with the bundled kernel, each time from a cold boot. It also
compares the number of epochs and the end position with the manifest.

## Trust

- **A bundle from somebody else is untrusted input.** Only the member names above are accepted, and
  sizes and hashes are checked before a part is used. Its kernel runs in QEMU, and
  its network card is connected to nothing. The card is there because a program that used the network
  replays only on a machine that has one, if an older Laplace recorded it. When an agent opens a bundle, gdb loads no scripts from it.
- **A bundle holds the program's memory and its inputs.** Treat it as confidential if they were.

## In the code

`tools/laplace_bundle.py` is the format, `tools/laplace-bundle` the command. Replays go through
`verify_replay` in `tools/laplace_fuzz_proto.py`, which boots the kernel with `inspect verify`. Tests:
`tests/test_bundle.py`, `tests/qemu/bundle_gate.py`.
