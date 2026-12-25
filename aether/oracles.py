"""What must hold in every run. An oracle reads what the nodes printed and
returns the first violation, or None.

  fencing     PRAXIS-INV-02: no store takes a record of a generation older than
              one it has promised ("promised gen=G", "stores gen=G")
  wap         METRON-INV-01: a manifest is never torn; -02: rows that were
              acknowledged are never gone (tests' ledger prints both, and what
              it has published when it starts)
  sqlite_wal  SQLite WAL crash-consistency: WAL headers and frames must pass
              SQLite cumulative checksums with no torn/truncated frames,
              PRAGMA integrity_check must return ok after power cuts, and
              committed WAL sequences/cursors must never regress
  healthy     no program dies of a signal, or exits with a status that is not 0

A scenario's `never` adds regular expressions that no line may match.
"""

import os
import re
import shutil
import sqlite3
import struct
import tempfile

_WAL_MAGIC_LE = 0x377F0682
_WAL_MAGIC_BE = 0x377F0683
_WAL_FORMAT = 3007000
_WAL_HDR_SIZE = 32
_WAL_FRAME_HDR_SIZE = 24

_SQLITE_BAD_RE = re.compile(
    r"database disk image is malformed"
    r"|file is not a database"
    r"|\bwal\s+(?:TORN|CORRUPT|LOST|TRUNCATED|UNFSYNCED)\b"
    r"|\bsqlite\b.*\b(?:corrupt|malformed|torn|integrity_check\s+failed)\b",
    re.IGNORECASE,
)


def _bad(oracle, line):
    return {"oracle": oracle, "node": line[1], "at_ns": line[0], "text": line[2]}


def _wal_checksum(data, big_endian, s0=0, s1=0):
    """SQLite WAL cumulative 64-bit checksum (two 32-bit unsigned integers)."""
    fmt = ">2I" if big_endian else "<2I"
    for x0, x1 in struct.iter_unpack(fmt, data):
        s0 = (s0 + x0 + s1) & 0xFFFFFFFF
        s1 = (s1 + x1 + s0) & 0xFFFFFFFF
    return s0, s1


def verify_sqlite_wal(db_path, *, expected_committed=None, query=None, node=1, at_ns=0):
    """Verify SQLite WAL crash-consistency on `db_path` (and `db_path`-wal).

    Checks (fail-closed):
      1. Main database file exists and is readable.
      2. If a non-empty `-wal` file exists, its 32-byte header magic, format
         version, page size, and header checksum are valid; there are no
         partial/torn trailing frame bytes; every frame matching the active
         WAL salts has a valid page number and cumulative checksum; and no
         later frame re-matches active salts after a salt mismatch.
      3. On an isolated copy (so evidence files are never mutated), SQLite
         recovers the WAL and `PRAGMA integrity_check` returns strictly "ok".
      4. If `expected_committed` is given, verifies durability against either
         `query` (integer result >= expected_committed) or the count of valid
         WAL commit frames when `query` is omitted.

    Returns None when consistent, or a violation dict on failure.
    """
    def fail(msg):
        return _bad("sqlite_wal", (at_ns, node, msg))

    if not db_path or not os.path.isfile(db_path):
        return fail(f"SQLite database missing: {db_path!r}")

    wal_path = db_path + "-wal"
    valid_commits = 0
    if os.path.exists(wal_path):
        try:
            with open(wal_path, "rb") as f:
                raw = f.read()
        except OSError as e:
            return fail(f"WAL unreadable: {e}")

        if 0 < len(raw) < _WAL_HDR_SIZE:
            return fail(f"WAL header torn/truncated: {len(raw)} bytes")

        if len(raw) >= _WAL_HDR_SIZE:
            magic, fmt_ver, page_size, _ckpt, salt1, salt2, hs0, hs1 = struct.unpack(">8I", raw[:_WAL_HDR_SIZE])
            if magic not in (_WAL_MAGIC_LE, _WAL_MAGIC_BE):
                return fail(f"WAL header invalid magic: 0x{magic:08x}")
            if fmt_ver != _WAL_FORMAT:
                return fail(f"WAL header invalid format version: {fmt_ver}")
            if page_size < 512 or page_size > 65536 or (page_size & (page_size - 1)) != 0:
                return fail(f"WAL header invalid page size: {page_size}")
            big = magic == _WAL_MAGIC_BE
            cs0, cs1 = _wal_checksum(raw[:24], big)
            if (cs0, cs1) != (hs0, hs1):
                return fail("WAL header checksum mismatch (torn header)")

            frame_size = _WAL_FRAME_HDR_SIZE + page_size
            body_len = len(raw) - _WAL_HDR_SIZE
            if body_len % frame_size != 0:
                return fail(f"WAL frame torn/truncated: {body_len % frame_size} trailing bytes")

            s0, s1 = hs0, hs1
            nframes = body_len // frame_size
            salt_ended = False
            for idx in range(nframes):
                off = _WAL_HDR_SIZE + idx * frame_size
                fhdr = raw[off:off + _WAL_FRAME_HDR_SIZE]
                page = raw[off + _WAL_FRAME_HDR_SIZE:off + frame_size]
                pgno, db_size, fs1, fs2, fcs0, fcs1 = struct.unpack(">6I", fhdr)
                if (fs1, fs2) != (salt1, salt2):
                    salt_ended = True
                    continue
                if salt_ended:
                    return fail(f"WAL frame {idx} re-matched active salt after mismatch (reordered/torn WAL)")
                if pgno == 0:
                    return fail(f"WAL frame {idx} has invalid page number 0")
                s0, s1 = _wal_checksum(fhdr[:8], big, s0, s1)
                s0, s1 = _wal_checksum(page, big, s0, s1)
                if (s0, s1) != (fcs0, fcs1):
                    return fail(f"WAL frame {idx} (page {pgno}) checksum mismatch (torn/corrupt frame)")
                if db_size > 0:
                    valid_commits += 1

    # Replay WAL and run PRAGMA integrity_check on an isolated copy so the
    # original files remain untouched as forensic evidence.
    with tempfile.TemporaryDirectory(prefix="laplace-wal-check-") as tmp:
        copy_db = os.path.join(tmp, os.path.basename(db_path))
        shutil.copy2(db_path, copy_db)
        for suffix in ("-wal", "-shm"):
            src = db_path + suffix
            if os.path.isfile(src):
                shutil.copy2(src, copy_db + suffix)
        con = None
        try:
            con = sqlite3.connect(copy_db)
            rows = con.execute("PRAGMA integrity_check").fetchall()
            if rows != [("ok",)]:
                detail = "; ".join(str(r[0]) for r in rows[:4]) if rows else "empty result"
                return fail(f"SQLite PRAGMA integrity_check failed: {detail}")
            if expected_committed is not None and query is not None:
                got_row = con.execute(query).fetchone()
                got = int(got_row[0]) if got_row and got_row[0] is not None else 0
                if got < expected_committed:
                    return fail(
                        f"WAL un-fsynced/lost commits: recovered {got}, expected >= {expected_committed}"
                    )
        except sqlite3.Error as e:
            return fail(f"SQLite WAL recovery error: {e}")
        finally:
            if con is not None:
                con.close()

    if expected_committed is not None and query is None and valid_commits < expected_committed:
        return fail(
            f"WAL un-fsynced/lost commit frames: found {valid_commits}, expected >= {expected_committed}"
        )
    return None


def sqlite_wal(run):
    """SQLite WAL crash-consistency oracle over node logs and attached DBs."""
    committed = {}
    for line in run.lines:
        at_ns, node, text = line
        if not node:
            continue
        m_up = re.match(r"up\s+cursor=(\d+)\s+integrity=(.+)", text)
        if m_up:
            cursor, status = int(m_up[1]), m_up[2].strip()
            if status != "ok":
                return _bad("sqlite_wal", (at_ns, node, f"SQLite integrity check failed: {text}"))
            top = committed.get(node, 0)
            if cursor < top:
                return _bad("sqlite_wal", (at_ns, node, f"{text}, and cursor={top} was previously durable"))
            committed[node] = max(top, cursor)
            continue
        m_int = re.search(r"\bintegrity=(\S+)", text)
        if m_int and m_int[1] != "ok":
            return _bad("sqlite_wal", (at_ns, node, f"SQLite integrity check failed: {text}"))
        if _SQLITE_BAD_RE.search(text):
            return _bad("sqlite_wal", line)
        m_wal = re.match(r"wal\s+(committed|recovered)\s+(?:seq|tx|cursor|frames)=(\d+)", text)
        if m_wal:
            kind, val = m_wal[1], int(m_wal[2])
            top = committed.get(node, 0)
            if kind == "committed":
                committed[node] = max(top, val)
            elif val < top:
                return _bad("sqlite_wal", (at_ns, node, f"{text}, and {top} was committed"))

    for item in getattr(run, "wal_dbs", ()) or ():
        if isinstance(item, str):
            v = verify_sqlite_wal(item)
        elif isinstance(item, dict):
            v = verify_sqlite_wal(**item)
        else:
            db_path, expected, query = (item + (None, None))[:3]
            v = verify_sqlite_wal(db_path, expected_committed=expected, query=query)
        if v:
            return v
    return None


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


ORACLES = {"fencing": fencing, "wap": wap, "sqlite_wal": sqlite_wal, "healthy": healthy}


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
