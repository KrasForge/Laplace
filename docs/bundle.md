# Recording bundles: `laplace.bundle-v1` (#281)

A bundle (`NAME.laplace`) is one file that holds a recording and everything
needed to replay it somewhere else: the kernel that made it, the disk with its
keyframes and journals, the seed image, and the programs with their symbols.

```sh
tools/laplace-bundle pack --disk disk.img -o race.laplace --program build/user/heisenbug.elf
tools/laplace-bundle info race.laplace
tools/laplace-bundle verify race.laplace --times 10
tools/laplace-bundle open race.laplace        # gdb on 127.0.0.1:1235, MCP on :1236
```

An agent opens one with the MCP tool `load_bundle`
([mcp-server.md](testing/mcp-server.md)). `laplace-fuzz` and `laplace-sim` write
their findings as bundles.

## Contents

A zip archive with these members, and no others:

| Member | |
|---|---|
| `manifest.json` | what is inside, the SHA-256 of every part, build IDs, the machine's memory and accelerator, and the replay verdict. Schema: `schemas/laplace.bundle-v1.json` |
| `laplace.elf` | the kernel that recorded; a replay needs the same one |
| `disk.sparse` | the recording's disk without its holes |
| `seed.cpio` | the seed image, if the machine had one |
| `programs/NAME` | programs with DWARF, for gdb |

- Packing replays the recording from a cold boot first, and refuses one that is
  not byte-exact. `--no-verify` packs it anyway; the manifest then says
  `"verify": null`.
- Members carry no times or owners: the same parts give the same file.
- A bundle is untrusted input. Only the names above are accepted, and sizes and
  hashes are checked before a part is used. Its kernel runs in QEMU without a
  network card, and gdb loads no scripts from it.
- A bundle holds the program's memory at every keyframe, and its inputs. Treat
  it as confidential if they were.

## What a power cut leaves

Every superblock has two copies, A and B (`include/ab_superblock.h`). A commit
writes only the one that does not hold the current state, with a sequence number
and a CRC, between two disk flushes. A cut in the middle of any sector leaves
the preceding keyframe, and the recording up to it replays.

Checked by `tests/test_torn_commit.c` (a cut at each sector write of a commit)
and, booted, by `tests/qemu/torn_gate.py`. Bundles: `tests/test_bundle.py`,
`tests/qemu/bundle_gate.py`.
