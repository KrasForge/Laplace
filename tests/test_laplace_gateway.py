#!/usr/bin/env python3
"""tools/laplace-gateway and tools/laplace-run confinement (LAPLACE-INV-05):
mutual TLS + bearer token on :1236 MCP, mutual TLS dark-mesh TCP-over-TLS proxy
on :1235 gdbstub, and loopback-only $GDB_HOST enforcement in tools/laplace-run."""

import http.client
import json
import os
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
TOKEN = "t" * 40


def port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def pki(d):
    def openssl(*args):
        subprocess.run(["openssl", *args], cwd=d, check=True, capture_output=True)
    for ca in ("ca", "other"):
        openssl("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", f"{ca}.key", "-out", f"{ca}.crt",
                "-subj", f"/CN={ca}", "-days", "1", "-addext", "keyUsage=critical,keyCertSign")
    with open(os.path.join(d, "ext"), "w") as f:
        f.write("subjectAltName=IP:127.0.0.1\nauthorityKeyIdentifier=keyid\n")
    for name, ca in (("server", "ca"), ("client", "ca"), ("stranger", "other")):
        openssl("req", "-newkey", "rsa:2048", "-nodes", "-keyout", f"{name}.key", "-out", f"{name}.csr", "-subj", f"/CN={name}")
        openssl("x509", "-req", "-in", f"{name}.csr", "-CA", f"{ca}.crt", "-CAkey", f"{ca}.key", "-CAcreateserial",
                "-extfile", "ext", "-out", f"{name}.crt", "-days", "1")


def machine(listener, busy):
    """Echoes like the kernel: noise first, then the reply; checks that nobody interrupts."""
    while True:
        conn, _ = listener.accept()
        live = None
        for line in conn.makefile("rb"):
            message = json.loads(line)
            if live is not None:            # it ran live until this arrived
                conn.sendall(json.dumps({"jsonrpc": "2.0", "id": live, "result": {
                    "content": [{"type": "text", "text": "ran live and stopped"}], "isError": False}}).encode() + b"\n")
                live = None
            if message.get("params", {}).get("name") == "resume":
                live = message["id"]
                continue
            assert not busy.is_set(), "two requests at once"
            busy.set()
            time.sleep(0.02)
            tool = message.get("params", {}).get("name")
            if tool == "hang up":
                busy.clear()
                break
            busy.clear()
            if message["method"] == "tools/list":
                result = {"tools": [{"name": "where", "description": "", "inputSchema": {"type": "object"}}]}
            else:
                result = {"content": [{"type": "text", "text": "x" * 5000 if tool == "long" else tool}], "isError": False}
            conn.sendall(b"boot noise\n" + json.dumps(
                {"jsonrpc": "2.0", "id": message["id"], "result": result}).encode() + b"\n")
        conn.close()


def gdb_stub(listener, hits):
    """Stand-in for QEMU's loopback :1235 gdbstub speaking GDB RSP."""
    while True:
        try:
            conn, _ = listener.accept()
        except OSError:
            return
        hits.append(1)
        try:
            while True:
                data = conn.recv(4096)
                if not data:
                    break
                if b"$Hg0#df" in data:
                    conn.sendall(b"+$OK#9a")
                else:
                    conn.sendall(b"+$#00")
        except OSError:
            pass
        finally:
            conn.close()


def wait_port(p):
    for _ in range(100):
        try:
            socket.create_connection(("127.0.0.1", p), timeout=1).close()
            return
        except OSError:
            time.sleep(0.05)
    raise AssertionError(f"port {p} did not open")


def test_laplace_run_gdb_host_confinement():
    """LAPLACE-INV-05: tools/laplace-run must refuse non-loopback GDB_HOST."""
    run_script = os.path.join(ROOT, "tools", "laplace-run")
    with tempfile.TemporaryDirectory() as d:
        fake_qemu = os.path.join(d, "fake-qemu")
        invoked = os.path.join(d, "invoked")
        with open(fake_qemu, "w") as f:
            f.write(f"#!/bin/sh\nprintf '%s\\n' \"$@\" > '{invoked}'\nexit 0\n")
        os.chmod(fake_qemu, 0o755)
        fake_tree = os.path.join(d, "tree")
        os.makedirs(os.path.join(fake_tree, "tools"))
        os.makedirs(os.path.join(fake_tree, "boot"))
        os.makedirs(os.path.join(fake_tree, "seed"))
        script_copy = os.path.join(fake_tree, "tools", "laplace-run")
        with open(run_script, "rb") as src, open(script_copy, "wb") as dst:
            dst.write(src.read())
        os.chmod(script_copy, 0o755)
        open(os.path.join(fake_tree, "boot", "laplace.elf"), "wb").close()
        open(os.path.join(fake_tree, "seed", "demo.cpio"), "wb").close()
        disk = os.path.join(d, "disk.img")

        for bad_host in ("0.0.0.0", "::", "192.168.1.10", "10.0.0.1", "127.0.0.1,server", "example.com"):
            if os.path.exists(invoked):
                os.unlink(invoked)
            env = {**os.environ, "QEMU": fake_qemu, "GDB_HOST": bad_host}
            r = subprocess.run([script_copy, "--disk", disk], env=env, capture_output=True, text=True)
            assert r.returncode == 2, (bad_host, r.returncode, r.stderr)
            assert "LAPLACE-INV-05" in r.stderr and "non-loopback" in r.stderr, (bad_host, r.stderr)
            assert not os.path.exists(invoked), f"QEMU was invoked for non-loopback GDB_HOST={bad_host}"

        for good_host in (None, "127.0.0.1", "localhost", "::1", "[::1]"):
            if os.path.exists(invoked):
                os.unlink(invoked)
            env = {k: v for k, v in os.environ.items() if k != "GDB_HOST"}
            env["QEMU"] = fake_qemu
            if good_host is not None:
                env["GDB_HOST"] = good_host
            r = subprocess.run([script_copy, "--disk", disk], env=env, capture_output=True, text=True)
            assert r.returncode == 0, (good_host, r.returncode, r.stderr)
            assert os.path.exists(invoked), f"QEMU was not invoked for loopback GDB_HOST={good_host}"
            args = open(invoked).read().splitlines()
            expected_host = good_host or "127.0.0.1"
            assert f"tcp:{expected_host}:1235,server,nowait,nodelay" in args, (good_host, args)


def test_gdb_mtls_proxy():
    """LAPLACE-INV-05: :1235 gdbstub proxy requires TLS 1.2+ + client-CA mTLS."""
    with tempfile.TemporaryDirectory() as d:
        pki(d)
        with open(os.path.join(d, "token"), "w") as f:
            f.write(TOKEN + "\n")

        # Sabotage: --gdb-listen without --upstream-gdb-port must fail closed.
        bad_start = subprocess.run(
            [sys.executable, os.path.join(ROOT, "tools", "laplace-gateway"),
             "--listen", "none", "--gdb-listen", f"127.0.0.1:{port()}",
             "--cert", f"{d}/server.crt", "--key", f"{d}/server.key", "--client-ca", f"{d}/ca.crt"],
            capture_output=True, text=True)
        assert bad_start.returncode != 0, "gateway allowed --gdb-listen without --upstream-gdb-port"

        hits = []
        upstream = socket.create_server(("127.0.0.1", 0))
        threading.Thread(target=gdb_stub, args=(upstream, hits), daemon=True).start()
        gdb_port = port()
        mcp_port = port()
        gateway = subprocess.Popen(
            [sys.executable, os.path.join(ROOT, "tools", "laplace-gateway"),
             "--listen", f"127.0.0.1:{mcp_port}",
             "--gdb-listen", f"127.0.0.1:{gdb_port}",
             "--upstream-port", "0",
             "--upstream-gdb-port", str(upstream.getsockname()[1]),
             "--cert", f"{d}/server.crt", "--key", f"{d}/server.key",
             "--client-ca", f"{d}/ca.crt", "--token-file", f"{d}/token"],
            stderr=subprocess.DEVNULL)
        try:
            wait_port(gdb_port)

            # 1. Sabotage: plaintext unauthenticated TCP must fail closed without reaching upstream.
            with socket.create_connection(("127.0.0.1", gdb_port), timeout=5) as raw:
                raw.settimeout(3)
                try:
                    raw.sendall(b"+$Hg0#df")
                    reply = raw.recv(64)
                except OSError:
                    reply = b""
                assert b"OK" not in reply, f"plaintext client reached gdbstub: {reply!r}"
            time.sleep(0.1)
            assert len(hits) == 0, f"plaintext client reached upstream gdbstub: {hits}"

            # 2. Sabotage: TLS without client certificate must fail closed.
            ctx_nocert = ssl.create_default_context(cafile=f"{d}/ca.crt")
            rejected = False
            try:
                with socket.create_connection(("127.0.0.1", gdb_port), timeout=5) as raw:
                    with ctx_nocert.wrap_socket(raw, server_hostname="127.0.0.1") as tls:
                        tls.settimeout(3)
                        tls.sendall(b"+$Hg0#df")
                        data = tls.recv(64)
                        rejected = (data == b"")
            except OSError:
                rejected = True
            assert rejected, "TLS client without client cert was accepted"
            time.sleep(0.1)
            assert len(hits) == 0, f"no-cert client reached upstream gdbstub: {hits}"

            # 3. Sabotage: TLS with client cert from untrusted CA must fail closed.
            ctx_stranger = ssl.create_default_context(cafile=f"{d}/ca.crt")
            ctx_stranger.load_cert_chain(f"{d}/stranger.crt", f"{d}/stranger.key")
            rejected = False
            try:
                with socket.create_connection(("127.0.0.1", gdb_port), timeout=5) as raw:
                    with ctx_stranger.wrap_socket(raw, server_hostname="127.0.0.1") as tls:
                        tls.settimeout(3)
                        tls.sendall(b"+$Hg0#df")
                        data = tls.recv(64)
                        rejected = (data == b"")
            except OSError:
                rejected = True
            assert rejected, "client with untrusted CA cert was accepted"
            time.sleep(0.1)
            assert len(hits) == 0, f"stranger-cert client reached upstream gdbstub: {hits}"

            # 4. Sabotage: TLS < 1.2 downgrade attempt must fail closed.
            import warnings
            ctx_old = ssl.create_default_context(cafile=f"{d}/ca.crt")
            ctx_old.load_cert_chain(f"{d}/client.crt", f"{d}/client.key")
            try:
                with warnings.catch_warnings():
                    warnings.simplefilter("ignore", DeprecationWarning)
                    ctx_old.maximum_version = ssl.TLSVersion.TLSv1_1
                old_rejected = False
                try:
                    with socket.create_connection(("127.0.0.1", gdb_port), timeout=5) as raw:
                        with ctx_old.wrap_socket(raw, server_hostname="127.0.0.1") as tls:
                            tls.settimeout(3)
                            tls.sendall(b"+$Hg0#df")
                            old_rejected = (tls.recv(64) == b"")
                except OSError:
                    old_rejected = True
                assert old_rejected, "TLS 1.1 downgrade was accepted"
            except (ValueError, ssl.SSLError):
                pass  # OpenSSL SECLEVEL already disables TLS < 1.2 client-side
            time.sleep(0.1)
            assert len(hits) == 0, f"downgrade client reached upstream gdbstub: {hits}"

            # 5. Valid mTLS client (TLS 1.2+) exchanges GDB RSP packets cleanly.
            ctx_ok = ssl.create_default_context(cafile=f"{d}/ca.crt")
            ctx_ok.load_cert_chain(f"{d}/client.crt", f"{d}/client.key")
            with socket.create_connection(("127.0.0.1", gdb_port), timeout=5) as raw:
                with ctx_ok.wrap_socket(raw, server_hostname="127.0.0.1") as tls:
                    assert tls.version() in ("TLSv1.2", "TLSv1.3"), tls.version()
                    tls.settimeout(5)
                    tls.sendall(b"+$Hg0#df")
                    assert tls.recv(64) == b"+$OK#9a"
            assert len(hits) == 1
        finally:
            gateway.terminate()
            gateway.wait(10)

        # 6. Standalone --listen none --gdb-listen mode (no --token-file needed) still enforces mTLS.
        gdb_only_port = port()
        gw_only = subprocess.Popen(
            [sys.executable, os.path.join(ROOT, "tools", "laplace-gateway"),
             "--listen", "none",
             "--gdb-listen", f"127.0.0.1:{gdb_only_port}",
             "--upstream-gdb-port", str(upstream.getsockname()[1]),
             "--cert", f"{d}/server.crt", "--key", f"{d}/server.key",
             "--client-ca", f"{d}/ca.crt"],
            stderr=subprocess.DEVNULL)
        try:
            wait_port(gdb_only_port)
            ctx_ok = ssl.create_default_context(cafile=f"{d}/ca.crt")
            ctx_ok.load_cert_chain(f"{d}/client.crt", f"{d}/client.key")
            with socket.create_connection(("127.0.0.1", gdb_only_port), timeout=5) as raw:
                with ctx_ok.wrap_socket(raw, server_hostname="127.0.0.1") as tls:
                    tls.settimeout(5)
                    tls.sendall(b"+$Hg0#df")
                    assert tls.recv(64) == b"+$OK#9a"
            assert len(hits) == 2
        finally:
            gw_only.terminate()
            gw_only.wait(10)
            upstream.close()


def test_mcp_gateway():
    with tempfile.TemporaryDirectory() as d:
        pki(d)
        with open(os.path.join(d, "token"), "w") as f:
            f.write(TOKEN + "\n")
        listener = socket.create_server(("127.0.0.1", 0))
        threading.Thread(target=machine, args=(listener, threading.Event()), daemon=True).start()
        listener2 = socket.create_server(("127.0.0.1", 0))
        threading.Thread(target=machine, args=(listener2, threading.Event()), daemon=True).start()
        at = port()
        gateway = subprocess.Popen(
            [sys.executable, os.path.join(ROOT, "tools", "laplace-gateway"), "--listen", f"127.0.0.1:{at}",
             "--upstream-port", str(listener.getsockname()[1]), "--cert", f"{d}/server.crt", "--key", f"{d}/server.key",
             "--client-ca", f"{d}/ca.crt", "--token-file", f"{d}/token"], stderr=subprocess.DEVNULL)

        def ask(message, token=TOKEN, cert="client", method="POST", path="/mcp"):
            context = ssl.create_default_context(cafile=f"{d}/ca.crt")
            if cert:
                context.load_cert_chain(f"{d}/{cert}.crt", f"{d}/{cert}.key")
            conn = http.client.HTTPSConnection("127.0.0.1", at, context=context, timeout=20)
            body = message if isinstance(message, bytes) else json.dumps(message).encode()
            try:
                conn.request(method, path, body, {"Authorization": f"Bearer {token}"})
                answer = conn.getresponse()
                return answer.status, answer.read()
            except OSError:
                return "refused", b""
            finally:
                conn.close()
        try:
            for _ in range(100):
                try:
                    socket.create_connection(("127.0.0.1", at)).close()
                    break
                except OSError:
                    time.sleep(0.05)
            call = {"jsonrpc": "2.0", "id": 7, "method": "tools/list"}
            status, body = ask(call)
            names = [t["name"] for t in json.loads(body)["result"]["tools"]]
            assert status == 200 and "where" in names and "inspect_backtrace" in names
            assert "load_bundle" not in names             # no --bundles: clients cannot open files here

            def tool(name, **args):
                status, body = ask({"jsonrpc": "2.0", "id": 9, "method": "tools/call",
                                    "params": {"name": name, "arguments": args}})
                assert status == 200, status
                r = json.loads(body)["result"]
                return r["content"][0]["text"], r["isError"]
            assert tool("where") == ("where", False)
            text, bad = tool("long")                      # more than 2 KiB: the start, and the rest in pages
            assert not bad and len(text) < 2048 and "read_spill" in text
            got, at_byte = "", 0
            while True:
                page, bad = tool("read_spill", id="spill-1", offset=at_byte)
                assert not bad and len(page) < 2048
                got += page.rsplit("\n[", 1)[0]
                if page.endswith("[the end]"):
                    break
                at_byte = len(got)
            assert got == "x" * 5000
            assert tool("read_spill", id="../token")[1] and tool("load_bundle", path="/etc/passwd")[1]
            assert ask({"jsonrpc": "2.0", "method": "notifications/initialized"}) == (202, b"")
            assert ask(call, cert=None)[0] == "refused" and ask(call, cert="stranger")[0] == "refused"
            assert ask(call, token="x" * 40)[0] == 401 and ask(call, token="")[0] == 401
            assert ask(call, method="GET")[0] == 405 and ask(call, path="/other")[0] == 404
            assert ask(b"[]")[0] == 400 and ask(b"{")[0] == 400 and ask(b" " * 70000)[0] == 413
            results = {}
            threads = [threading.Thread(target=lambda i=i: results.update({i: ask({**call, "id": i})})) for i in range(8)]
            for t in threads:
                t.start()
            for t in threads:
                t.join()
            assert all(json.loads(results[i][1])["id"] == i for i in range(8))
            assert ask({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "hang up"}})[0] == 502
            assert ask(call)[0] == 200                    # and it connects again

            # `resume` is answered when the next request stops the machine: from
            # another client of the gateway, or on the bridge's standard input.
            def tool(ident, name):
                return {"jsonrpc": "2.0", "id": ident, "method": "tools/call", "params": {"name": name, "arguments": {}}}
            got = []
            runs = threading.Thread(target=lambda: got.append(ask(tool(20, "resume"))))
            runs.start()
            time.sleep(0.5)
            assert not got, "resume waits"
            status, body = ask(tool(21, "where"))
            runs.join(10)
            assert status == 200 and b"where" in body and got and b"ran live and stopped" in got[0][1], (body, got)
            bridge = subprocess.Popen([sys.executable, os.path.join(ROOT, "tools", "laplace-mcp"), "--port",
                                       str(listener2.getsockname()[1])], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
            for ident, name in ((30, "resume"), (31, "where"), (32, "resume")):
                bridge.stdin.write(json.dumps(tool(ident, name)) + "\n")
                bridge.stdin.flush()
                time.sleep(0.2)
            out, _ = bridge.communicate(timeout=20)       # the end of the input stops the last one
            assert [json.loads(x)["id"] for x in out.splitlines()] == [30, 31, 32], out
        finally:
            gateway.terminate()
            gateway.wait(10)


def main():
    test_laplace_run_gdb_host_confinement()
    test_gdb_mtls_proxy()
    test_mcp_gateway()
    print("laplace-gateway: all checks passed")


if __name__ == "__main__":
    main()
