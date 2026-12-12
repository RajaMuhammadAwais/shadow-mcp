#!/usr/bin/env python3
import os
import socket
import subprocess
import sys
import tempfile
import time

binary = os.path.abspath(sys.argv[1])
with socket.socket() as probe:
    probe.bind(("127.0.0.1", 0))
    port = probe.getsockname()[1]

with tempfile.NamedTemporaryFile("w", delete=False) as policy:
    policy.write("allowed.example\n")
    policy_path = policy.name

proc = subprocess.Popen(
    [binary, "--allowlist", policy_path, "--port", str(port)],
    stdout=subprocess.PIPE,
    stderr=subprocess.PIPE,
    text=True,
)

def request(payload):
    last_error = None
    for _ in range(30):
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=1) as client:
                client.settimeout(2)
                client.sendall(payload.encode("ascii"))
                return client.recv(4096).decode("ascii", errors="replace")
        except OSError as exc:
            last_error = exc
            time.sleep(0.05)
    raise RuntimeError(f"proxy did not start: {last_error}")

try:
    denied = request("CONNECT not-allowed.example:443 HTTP/1.1\r\nHost: not-allowed.example\r\n\r\n")
    assert denied.startswith("HTTP/1.1 403"), denied

    wrong_port = request("CONNECT allowed.example:80 HTTP/1.1\r\nHost: allowed.example\r\n\r\n")
    assert wrong_port.startswith("HTTP/1.1 403"), wrong_port

    malformed = request("CONNECT 127.0.0.1:443 HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
    assert malformed.startswith("HTTP/1.1 400"), malformed

    oversized = request("X" * 17000)
    assert oversized.startswith("HTTP/1.1 400"), oversized

    print("PASS: proxy rejects disallowed host, non-443 port, IP literal, and oversized headers")
finally:
    proc.terminate()
    try:
        stdout, stderr = proc.communicate(timeout=3)
    except subprocess.TimeoutExpired:
        proc.kill()
        stdout, stderr = proc.communicate()
    os.unlink(policy_path)
    if proc.returncode not in (0, -15):
        raise RuntimeError(f"proxy exited unexpectedly ({proc.returncode}): {stderr}\n{stdout}")
