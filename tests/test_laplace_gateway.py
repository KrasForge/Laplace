#!/usr/bin/env python3
"""tools/laplace-gateway against a stand-in for the kernel's serial port:
mutual TLS, the bearer token, one request at a time, a machine that is gone."""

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
        for line in conn.makefile("rb"):
            message = json.loads(line)
            assert not busy.is_set(), "two requests at once"
            busy.set()
            time.sleep(0.02)
            if message["method"] == "hang up":
                busy.clear()
                break
            busy.clear()
            if "id" in message:
                conn.sendall(b"boot noise\n" + json.dumps(
                    {"jsonrpc": "2.0", "id": message["id"], "result": {"method": message["method"]}}).encode() + b"\n")
        conn.close()


def main():
    with tempfile.TemporaryDirectory() as d:
        pki(d)
        with open(os.path.join(d, "token"), "w") as f:
            f.write(TOKEN + "\n")
        listener = socket.create_server(("127.0.0.1", 0))
        threading.Thread(target=machine, args=(listener, threading.Event()), daemon=True).start()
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
            assert (status, json.loads(body)["result"]["method"]) == (200, "tools/list")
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
            assert ask({"jsonrpc": "2.0", "id": 1, "method": "hang up"})[0] == 502
            assert ask(call)[0] == 200                    # and it connects again
        finally:
            gateway.terminate()
            gateway.wait(10)
    print("laplace-gateway: all checks passed")


if __name__ == "__main__":
    main()
