# Files

- [Recording bundles](bundles.md) - Pack a recording into one checked file, verify it, and open it for debugging on another computer.
- [Cluster simulation](cluster-simulation.md) - Run real programs as a small cluster on a simulated network and disk, inject faults, and turn a failure into a short, replayable list of faults.
- [Fuzzing](fuzzing.md) - Fuzz a program from a warm state in RAM, and get each crash as a small input with a verified recording.
- [Reverse debugging with gdb](reverse-debugging.md) - Attach stock gdb to a recorded Laplace machine and go backward from a failure to the instruction that caused it.
- [Finding races with schedule seeds](schedule-seeds.md) - Run a threaded program under many seeded schedules, find one that breaks it, and get the same failure every time.
- [One program in its own machine](sessions.md) - Record a program of your computer without packing an image, let an agent do it in a workspace, and check whether a repair holds.
