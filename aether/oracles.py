"""What must hold in every run. An oracle reads what the nodes printed and
returns the first violation, or None.

  fencing   PRAXIS-INV-02: no store takes a record of a generation older than
            one it has promised ("promised gen=G", "stores gen=G")
  wap       METRON-INV-01: a manifest is never torn; -02: rows that were
            acknowledged are never gone (tests' ledger prints both, and what it
            has published when it starts)
  healthy   no program dies of a signal, or exits with a status that is not 0

A scenario's `never` adds regular expressions that no line may match.
"""

import re


def _bad(oracle, line):
    return {"oracle": oracle, "node": line[1], "at_ns": line[0], "text": line[2]}


def fencing(run):
    promised = {}
    for line in run.lines:
        m = re.match(r"(promised|stores) gen=(\d+)", line[2])
        if not m or not line[1]:
            continue
        gen, top = int(m[2]), promised.get(line[1], 0)
        if m[1] == "promised":
            promised[line[1]] = max(top, gen)
        elif gen < top:
            return _bad("fencing", (line[0], line[1], f"{line[2]}, and it had promised gen={top}"))
    return None


def wap(run):
    acked = 0
    for line in run.lines:
        if not line[1]:
            continue
        if re.match(r"manifest TORN|rows LOST|server is at batch", line[2]):
            return _bad("wap", line)
        m = re.match(r"(acked|published) batches=(\d+)", line[2])
        if not m:
            continue
        if m[1] == "acked":
            acked = max(acked, int(m[2]))
        elif int(m[2]) < acked:
            return _bad("wap", (line[0], line[1], f"{line[2]}, and {acked} were acknowledged"))
    return None


def healthy(run):
    for line in run.lines:
        m = not line[1] and re.match(r"node (\d+)'s program (died of signal \d+|exited with status [1-9]\d*)", line[2])
        if m:
            return _bad("healthy", (line[0], int(m[1]), line[2]))
    return None


ORACLES = {"fencing": fencing, "wap": wap, "healthy": healthy}


def check_names(names):
    for n in names:
        if n not in ORACLES:
            raise ValueError(f"no oracle {n!r}: there are {', '.join(ORACLES)}")


def judge(scn, run):
    """The first violation in time, or None."""
    found = [v for v in (ORACLES[n](run) for n in scn.oracles) if v]
    for pattern in scn.never:
        line = next((x for x in run.lines if x[1] and re.search(pattern, x[2])), None)
        if line:
            found.append(_bad("never", line))
    if run.late:
        found.append({"oracle": "timeout", "node": 0, "at_ns": run.lines[-1][0] if run.lines else 0,
                      "text": "the run took too long"})
    return min(found, key=lambda v: v["at_ns"]) if found else None
