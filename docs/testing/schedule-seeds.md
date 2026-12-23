# Schedule seeds (how-to, #283)

A race shows up when threads are switched at the wrong instruction. With
`sched_seed=S` the switches, the clock, and the entropy of a run are functions of
the seed, so a seed that breaks the program breaks it every time, at the same
instruction. `tools/laplace-seeds` boots one machine per seed until one fails,
then checks it with a second boot:

```sh
tools/laplace-seeds --run "musl_aba 300" --seeds 1-200
tools/laplace-run --kvm --schedule-seed 17 'run="musl_aba 300"'     # record that one, for gdb
```

A run fails when it stops for anything but its last process exiting, when
`--match TEXT` appears on its console, or when it takes too long.

- A thread runs for a seeded number of conditional branches plus a few
  instructions. With an exact branch counter (KVM with a vPMU) most of that runs
  at full speed; without one every instruction is single-stepped, which is much
  slower but gives the same schedule.
- The seed does not cover console input, the network card, or a debugger that
  stops the machine.
- It is one CPU: a race that needs two cores' memory ordering does not appear.

The mechanism is in `include/core/det.h`. Gate: `tests/qemu/seed_gate.py`.
