"""A recording NBD server for crash-consistency fuzzing (#271). Standard library only.

QEMU attaches the machine's disk through it
(`-drive file=nbd:unix:SOCKET,format=raw,if=ide`), and every write and flush the
guest's disk sees is appended to a trace, in order, with the data:

    trace   := magic "LPWT0001" u64:size  record*
    record  := 'W' u64:offset u32:length bytes   a write
             | 'F'                               a flush (FLUSH CACHE): every
                                                 earlier write is durable

The served disk starts all zeros (sparse, in memory). The server speaks the
fixed newstyle handshake (NBD_OPT_EXPORT_NAME, NBD_OPT_GO / NBD_OPT_INFO) and
simple replies: READ, WRITE, FLUSH, DISC, TRIM and WRITE_ZEROES (both recorded
as writes of zeros).
"""

import os
import socket
import struct
import threading

NBDMAGIC = 0x4E42444D41474943
IHAVEOPT = 0x49484156454F5054
REPLY_MAGIC_OPT = 0x3E889045565A9
REQ_MAGIC = 0x25609513
SIMPLE_REPLY = 0x67446698
OPT_EXPORT_NAME, OPT_ABORT, OPT_INFO, OPT_GO = 1, 2, 6, 7
REP_ACK, REP_INFO = 1, 3
REP_ERR_UNSUP = (1 << 31) + 1
CMD_READ, CMD_WRITE, CMD_DISC, CMD_FLUSH, CMD_TRIM, CMD_WRITE_ZEROES = 0, 1, 2, 3, 4, 6
FLAG_HAS_FLAGS, FLAG_SEND_FLUSH, FLAG_SEND_TRIM, FLAG_SEND_WRITE_ZEROES = 1, 4, 32, 64
CHUNK = 4096

TRACE_MAGIC = b"LPWT0001"


class Disk:
    """A sparse disk in memory, 4 KiB chunks."""

    def __init__(self, size):
        self.size = size
        self.chunks = {}

    def read(self, off, n):
        out = bytearray()
        while n:
            c, o = divmod(off, CHUNK)
            k = min(n, CHUNK - o)
            ch = self.chunks.get(c)
            out += ch[o:o + k] if ch else bytes(k)
            off += k
            n -= k
        return bytes(out)

    def write(self, off, data):
        i = 0
        while i < len(data):
            c, o = divmod(off + i, CHUNK)
            k = min(len(data) - i, CHUNK - o)
            ch = self.chunks.get(c)
            if ch is None:
                ch = self.chunks[c] = bytearray(CHUNK)
            ch[o:o + k] = data[i:i + k]
            i += k


def recv_exact(s, n):
    buf = bytearray()
    while len(buf) < n:
        part = s.recv(n - len(buf))
        if not part:
            raise ConnectionError("client went away")
        buf += part
    return bytes(buf)


class RecordingServer:
    def __init__(self, sock_path, size, trace_path):
        self.sock_path = sock_path
        self.disk = Disk(size)
        self.trace = open(trace_path, "wb")
        self.trace.write(TRACE_MAGIC + struct.pack("<Q", size))
        self.writes = 0
        self.flushes = 0
        if os.path.exists(sock_path):
            os.unlink(sock_path)
        self.srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.srv.bind(sock_path)
        self.srv.listen(1)
        self.thread = threading.Thread(target=self.serve, daemon=True)
        self.thread.start()

    def record_write(self, off, data):
        self.trace.write(b"W" + struct.pack("<QI", off, len(data)) + data)
        self.writes += 1

    def serve(self):
        try:
            conn, _ = self.srv.accept()
        except OSError:
            return
        with conn:
            try:
                self.handshake(conn)
                self.transmit(conn)
            except (ConnectionError, OSError):
                pass
        self.trace.flush()

    def opt_reply(self, conn, opt, rtype, data=b""):
        conn.sendall(struct.pack(">QIII", REPLY_MAGIC_OPT, opt, rtype, len(data)) + data)

    def tflags(self):
        return FLAG_HAS_FLAGS | FLAG_SEND_FLUSH | FLAG_SEND_TRIM | FLAG_SEND_WRITE_ZEROES

    def handshake(self, conn):
        conn.sendall(struct.pack(">QQH", NBDMAGIC, IHAVEOPT, 3))      # fixed newstyle, no zeroes
        cflags = struct.unpack(">I", recv_exact(conn, 4))[0]
        while True:
            magic, opt, length = struct.unpack(">QII", recv_exact(conn, 16))
            data = recv_exact(conn, length) if length else b""
            if magic != IHAVEOPT:
                raise ConnectionError("bad option magic")
            if opt == OPT_EXPORT_NAME:
                reply = struct.pack(">QH", self.disk.size, self.tflags())
                if not cflags & 2:
                    reply += bytes(124)
                conn.sendall(reply)
                return
            if opt in (OPT_GO, OPT_INFO):
                info = struct.pack(">HQH", 0, self.disk.size, self.tflags())
                self.opt_reply(conn, opt, REP_INFO, info)
                self.opt_reply(conn, opt, REP_ACK)
                if opt == OPT_GO:
                    return
            elif opt == OPT_ABORT:
                self.opt_reply(conn, opt, REP_ACK)
                raise ConnectionError("aborted")
            else:
                self.opt_reply(conn, opt, REP_ERR_UNSUP)

    def transmit(self, conn):
        while True:
            magic, flags, typ, handle, off, length = struct.unpack(">IHHQQI", recv_exact(conn, 28))
            if magic != REQ_MAGIC:
                raise ConnectionError("bad request magic")
            if typ == CMD_READ:
                conn.sendall(struct.pack(">IIQ", SIMPLE_REPLY, 0, handle) + self.disk.read(off, length))
            elif typ == CMD_WRITE:
                data = recv_exact(conn, length)
                self.disk.write(off, data)
                self.record_write(off, data)
                conn.sendall(struct.pack(">IIQ", SIMPLE_REPLY, 0, handle))
            elif typ in (CMD_TRIM, CMD_WRITE_ZEROES):
                zeros = bytes(length)
                self.disk.write(off, zeros)
                self.record_write(off, zeros)
                conn.sendall(struct.pack(">IIQ", SIMPLE_REPLY, 0, handle))
            elif typ == CMD_FLUSH:
                self.trace.write(b"F")
                self.flushes += 1
                conn.sendall(struct.pack(">IIQ", SIMPLE_REPLY, 0, handle))
            elif typ == CMD_DISC:
                return
            else:
                conn.sendall(struct.pack(">IIQ", SIMPLE_REPLY, 22, handle))   # EINVAL

    def close(self):
        try:
            self.srv.close()
        finally:
            self.thread.join(5)
            self.trace.close()
            if os.path.exists(self.sock_path):
                os.unlink(self.sock_path)


def read_trace(path):
    """(size, ops): ops is a list of ("W", offset, data) and ("F",)."""
    ops = []
    with open(path, "rb") as f:
        if f.read(8) != TRACE_MAGIC:
            raise ValueError("not a write trace")
        size = struct.unpack("<Q", f.read(8))[0]
        while True:
            t = f.read(1)
            if not t:
                break
            if t == b"W":
                off, n = struct.unpack("<QI", f.read(12))
                ops.append(("W", off, f.read(n)))
            elif t == b"F":
                ops.append(("F",))
            else:
                raise ValueError("bad trace record")
    return size, ops
