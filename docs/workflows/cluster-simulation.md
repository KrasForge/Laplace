---
type: workflow
title: Cluster simulation
description: Run real programs as a small cluster on a simulated network and disk, inject faults, and turn a failure into a short, replayable list of faults.
tags: [distributed-systems, fault-injection, simulation, testing]
verified:
  - by: openwiki/0.11.0
    at: 2026-12-23T21:27:38.085Z
sources:
  - id: openwiki-source-435a9290c202cbd536392acc
    resource: repo://aether/campaign.py
  - id: openwiki-source-eaec520c3c0176746a2442d3
    resource: repo://aether/logos.py
  - id: openwiki-source-625af4b47d422e16ca75f444
    resource: repo://aether/multiverse.py
  - id: openwiki-source-64652e9482b4aed827dbfe65
    resource: repo://aether/oracles.py
  - id: openwiki-source-c64974021bdf3329f10efcec
    resource: repo://aether/transcript.py
  - id: openwiki-source-56c67d332894f57b89487e4c
    resource: repo://include/core/branch.h
  - id: openwiki-source-c5817f7a9837efc1e7ca3ca5
    resource: repo://include/core/sim.h
  - id: openwiki-source-d20ec4abc08eae839d33c908
    resource: repo://include/simplan.h
  - id: openwiki-source-3d0c3713e1d4974d35e2e3f7
    resource: repo://include/vdisk.h
  - id: openwiki-source-bb92d9a215cf66067c6c5b8f
    resource: repo://tools/laplace-sim
generated: { by: "claude-code", at: "2026-12-23T21:27:38.085Z" }
---

# Cluster simulation

`tools/laplace-sim` runs several real programs as the nodes of a cluster inside one Laplace machine.
The network, the disks, and the clock are simulated. A run is a function of the programs, a seed, and a
list of faults. When a rule breaks, you get the few faults that matter and a recording.

```sh
export QEMU_ACCEL=kvm
tools/laplace-sim run lease --seed 7 --faults 20          # one run and its log
tools/laplace-sim sweep ledger --seeds 1-200 --out found  # many runs
```

Exit status: 0 the rules held, 1 a rule was broken, 2 an error.

## What is simulated

- **Network**: node i is `10.0.0.i`. Each message takes a seeded time. TCP streams resend what is
  lost.
- **Disk**: `/data` belongs to the node and survives a power cut, but only as far as POSIX promises.
  What was not synced may be old, new, or torn. A new name may be gone until its directory is synced.
- **Clock**: when every node waits, time jumps to the next deadline. An hour of timeouts takes
  seconds. Wall clocks can be skewed.

`/tmp` is private too and is lost with the power. The rest of the filesystem is shared; treat it as
read-only. A program finds its number in `NODE` and the number of nodes in `NODES`.

## Your own scenario

A scenario is a JSON file. `aether/scenarios/lease.json` is one:

```json
{
  "name": "lease",
  "run": ["musl_lease", "musl_lease", "musl_lease"],
  "end": ["40s", "fail"],
  "oracles": ["fencing", "healthy"],
  "states": ["^(promised|leads|stores) gen=\\d+", "^up"],
  "faults": {"horizon": "30s", "net": [1, 2, 3], "power": [1, 2, 3], "pause": [1, 2, 3]}
}
```

`image` puts files of your computer into the machine, with their libraries. The docstring of
`aether/sandbox.py` explains every field.

**Oracles judge what the nodes print.** So the program must print what it did: which generation it
promised, which batch it acknowledged.

| Oracle | Rule |
|---|---|
| `healthy` | no program dies of a signal or exits with an error |
| `fencing` | no store accepts an older generation than it promised |
| `wap` | no torn manifest, and acknowledged rows are never gone |

`never` adds regular expressions that no line may match. A new oracle is a function in
`aether/oracles.py`.

## Faults

A fault is a trigger and an action, one per line:

```text
at 1500ms: cut 1>2 for 3s
msg 1>2 17: drop
disk 1 fsync 3: power 1 for 1s
say 1 2 "leader": pause 1 for 5s
```

Triggers name what a program does, not where its code is. So a plan keeps its meaning after a rebuild.
`include/simplan.h` has the whole language.

## From failure to fix

`sweep` with `--out` shrinks each kind of failure and stores two files:

- `NAME.transcript.json`: the faults that matter, the seed, and the rule they break;
- `NAME.laplace`: a verified [bundle](bundles.md) for debugging backward.

Shrinking removes faults while the same rule still breaks, then shortens them, and then ties timed ones
to something a node printed.

After your fix, run the transcript again on the new program:

```sh
tools/laplace-sim replay found/NAME.transcript.json --image /bin/server=./server
```

A transcript may come from a stranger. A file of your computer that it names is used only if its hash
matches, or if you name one with `--image`.

## Searching deeper

A bug that needs four faults in the right order is rarely hit by chance.
`laplace-sim explore lease --minutes 1` keeps the machine's state in RAM whenever the cluster reaches a
new protocol state, and goes on from there. So each fault has to be right only once. `states` in the
scenario says which printed lines name a state. Everything found is run again from a cold boot before
it is reported. [How much faster it is](../testing/gates-and-ci.md#searching-for-a-bug-of-several-faults).

## From a model checker

`laplace-sim import FILE.json` takes a counterexample of a Logos model and runs it against the real
programs. A file in `aether/bindings/` says which fault stands for which action of the model.

## Limits

- One CPU, and threads switch only at kernel entries. For races inside a program use
  [schedule seeds](schedule-seeds.md).
- Lost TCP acknowledgements are not simulated.

## In the code

In the kernel: `kernel/core/sim.c`, `kernel/core/branch.c`, `include/vdisk.h`. On the host: `aether/`.
Agents use the tools in `aether/mcp_tools.py`. Gates: `tests/qemu/sim_gate.py`, `transcript_gate.py`,
`multiverse_gate.py`. The [nightly sweep](../operations/releases-and-sweeps.md#the-nightly-sweep) runs
all this unattended.
