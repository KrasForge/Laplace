# Simulating a cluster (how-to)

Laplace can run several real programs as the nodes of a cluster in one machine,
on a simulated network and disk, with one virtual clock, and break things
between them from a seed. A run is a function of the seed and the faults: the
same two give the same log, byte for byte. It is also a recording, so whatever
goes wrong can be debugged backward.

```sh
make
export QEMU_ACCEL=kvm                                       # much faster, where there is KVM
tools/laplace-sim run lease --seed 7 --faults 20            # one run, and its log
tools/laplace-sim sweep ledger --seeds 1-200 --out found/   # many; keep what breaks
tools/laplace-sim explore lease --minutes 5 --out found/    # branch from deep states
```

`--run` replaces the scenario's commands (`;` between nodes). The two shipped
programs can be told to leave something out, to see it caught:

```
$ tools/laplace-sim sweep ledger --run "musl_ledger serve skip=file;musl_ledger feed 40" --seeds 1-24 --out found/
  wap: node 1 at 0.394056s: manifest TORN: 0 bytes
  6 faults, shrunk to 1 in 10 runs; 5 of 8 other seeds break it too:
    disk 1 rename 12: power 1 for 100ms
  found/ledger-wap-1.transcript.json
```

The example server itself had a bug that nobody planted: killed between its rename
and its fsync, it came back, found the new batch, and acknowledged what was only
in memory. A sweep over new seeds found it and shrank it to two faults.

## What is simulated

- **Nodes.** Each entry of `run=` is a node (1 to 16) with the address
  `10.0.0.N`. `NODE` and `NODES` are in its environment.
- **Network.** Each message takes a seeded time (`latency`). Links can be cut,
  one way or both, slowed, and single messages dropped, delayed, or duplicated.
  Streams retransmit what was lost, as TCP does.
- **Disk.** `/data` is the node's own and survives a power cut the way POSIX
  promises and no better: data that was not fsynced may be old, new, or torn; a
  name whose directory was not fsynced may be gone (`include/vdisk.h`). `/tmp`
  is the node's own and does not survive.
- **Time.** When every node waits, the clock jumps to the next deadline. An hour
  of three nodes keeping a lease takes about two seconds under KVM.

The faults are a plan, one line each: a trigger and what happens then. The whole
language is in `include/simplan.h`.

```
at 1500ms: cut 1>2 for 3s
disk 1 fsync 3: power 1 for 1s
say * 1 "leads gen=2": cut it-*
msg 1>2 17: drop
```

## Scenarios and oracles

A scenario (`aether/scenarios/*.json`, fields in `aether/sandbox.py`) says what
runs, what may break, and which rules must hold. `--image PATH=FILE` puts your own
program in the machine. The rules (`aether/oracles.py`) read only what the nodes
print:

| Oracle | Rule |
|---|---|
| `fencing` | a node that promised generation G stores nothing from an older one (PRAXIS-INV-02) |
| `wap` | readers see only whole, audited batches, and an acknowledged batch stays (METRON-INV-01, -02) |
| `healthy` | no program dies of a signal or exits with an error |
| `never` | no line matches the scenario's expressions |

A new program needs its rules added there, and lines that state what it did.

## Fault transcripts

What breaks a rule is shrunk to the faults that matter, shorter where they can
be, and tied to what a program does instead of a time where that still breaks
it. The result is a `laplace.fault-transcript-v1`
(`schemas/laplace.fault-transcript-v1.json`): seed, faults, the violation, the
hashes of the programs, how many other seeds break it too, and the bundle with
the recording.

```sh
tools/laplace-sim replay found/ledger-wap-1.transcript.json     # on the programs as they are now
tools/laplace-sim import counterexample.json                    # a Logos model's run
```

- Steps name the n-th message, disk operation, or line, never an address, so a
  transcript still means the same after a rebuild. It cannot survive every
  change: a program that does one more rename before the one that matters moves
  it. `other_seeds` says how much it depends on the exact timing.
- A program given with `--image` is used again only if it is still the same file.
  Built again, it has to be named: `replay T.json --image /bin/p=build/p`. So a
  transcript from somebody else cannot pull files of yours into a machine.
- `import` takes a `logos.counterexample-v1`. A binding
  (`aether/bindings/MODEL.json`) says what each action of the model is here.

## Exploring

A bug that needs four faults in the right order is rarely found by drawing four
at once. `explore` keeps the machine's state in RAM whenever a run gets to a
protocol state not seen before (the scenario's `states`), and goes on from there
with new faults. What it finds is an ordinary plan, and is run again from a cold
boot before it is reported.

`tests/qemu/multiverse_gate.py` measures it on one planted bug, a promise that is
written but not fsynced; see [the numbers](../benchmarks.md#searching-for-a-bug-of-several-faults-292).

## Every night

`tools/laplace-sim nightly deploy/nightly.json --out DIR` runs a list of sweeps
(`laplace.sweep-v1`) with new seeds each day. What it finds is shrunk, recorded,
and verified; then, if the environment says where (`aether/nightly.py`), the files
are uploaded to an S3 bucket and a summary is posted to a webhook.
`deploy/oikos/nightly-sweep.yaml` is a CronJob for Oikos that only uploads. With a
webhook as well, it was run in a local kind cluster with Garage, a stand-in for the
webhook, and closed network policies (2026-12-23): a planted bug's recording arrived in
the bucket and its summary at the webhook. It has not run on Oikos itself.

## Limits

- One CPU and one kernel: nodes do not really run in parallel, and a thread is
  switched only at kernel entries. Races inside a node are for
  [schedule seeds](schedule-seeds.md).
- Lost acknowledgements are not simulated, only lost data. No IPv6, no Unix
  sockets between nodes.
- Outside `/data` and `/tmp` the filesystem is shared, as are process ids and
  `/dev/shm`. The monotonic clock does not restart when a node reboots.
- The oracles see what programs print, not their memory.

Gates: `tests/qemu/sim_gate.py`, `transcript_gate.py`, `multiverse_gate.py`.
Unit tests: `tests/test_simplan.c`, `test_vdisk.c`, `test_aether.py`.
