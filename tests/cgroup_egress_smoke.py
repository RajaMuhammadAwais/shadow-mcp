#!/usr/bin/env python3
"""Privileged integration test for shadow-mcp-sandbox's cgroup connect filters.

Set SHADOW_CGROUP_ROOT to a writable cgroup v2 parent before running. The test
needs a kernel that supports cgroup sock_addr BPF and the caller needs the
privileges required to load and attach the program.
"""
import errno
import os
import socket
import subprocess
import sys
import threading

SKIP = 77

AGENT_CHECK = r'''
import errno, os, socket, sys
host, allowed_port = "127.0.0.1", int(sys.argv[1])
expected_proxy = "http://127.0.0.1:%d" % allowed_port
if os.environ.get("SHADOW_TEST_SECRET") is not None:
    raise SystemExit("inherited secret environment variable leaked to agent")
if os.environ.get("HTTPS_PROXY") != expected_proxy:
    raise SystemExit("sandbox did not set the configured proxy endpoint")
# The configured local TCP proxy endpoint is the one permitted connect().
with socket.create_connection((host, allowed_port), timeout=2) as client:
    client.sendall(b"cgroup-bpf-smoke")

def must_be_denied(family, address):
    sock = socket.socket(family, socket.SOCK_STREAM)
    sock.settimeout(2)
    try:
        sock.connect(address)
    except OSError as exc:
        if exc.errno not in (errno.EPERM, errno.EACCES):
            print("wrong denial for %r: %r" % (address, exc), file=sys.stderr)
            raise SystemExit(21)
    else:
        print("unexpectedly connected to %r" % (address,), file=sys.stderr)
        raise SystemExit(22)
    finally:
        sock.close()

must_be_denied(socket.AF_INET, ("127.0.0.2", allowed_port))
must_be_denied(socket.AF_INET, ("1.1.1.1", 443))
must_be_denied(socket.AF_INET6, ("::1", allowed_port, 0, 0))
'''


def main():
    if len(sys.argv) != 2:
        print("usage: cgroup_egress_smoke.py SHADOW_MCP_SANDBOX", file=sys.stderr)
        return 2
    cgroup_root = os.environ.get("SHADOW_CGROUP_ROOT")
    if not cgroup_root:
        print("SKIP: set SHADOW_CGROUP_ROOT to a writable cgroup v2 parent")
        return SKIP
    if os.geteuid() != 0:
        print("SKIP: run this privileged integration test as root")
        return SKIP
    uid_text = os.environ.get("SHADOW_TEST_UID") or os.environ.get("SUDO_UID")
    if not uid_text:
        print("SKIP: set SHADOW_TEST_UID or run via sudo from a non-root account")
        return SKIP
    try:
        uid = int(uid_text, 10)
    except ValueError:
        print("FAIL: SHADOW_TEST_UID/SUDO_UID must be a decimal UID", file=sys.stderr)
        return 2
    if uid == 0:
        print("SKIP: the target agent UID must be non-root")
        return SKIP
    if uid < 0:
        print("FAIL: target agent UID must not be negative", file=sys.stderr)
        return 2

    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind(("127.0.0.1", 0))
    listener.listen(1)
    listener.settimeout(10)
    port = listener.getsockname()[1]
    received = []
    server_error = []

    def accept_one():
        try:
            conn, _ = listener.accept()
            with conn:
                received.append(conn.recv(64))
        except Exception as exc:  # surfaced in the main thread below
            server_error.append(exc)

    server = threading.Thread(target=accept_one, daemon=True)
    server.start()
    command = [sys.executable, "-c", AGENT_CHECK, str(port)]
    args = [sys.argv[1], "--cgroup-root", cgroup_root, "--proxy-port", str(port)]
    args += ["--uid", str(uid)]
    args += ["--"] + command
    try:
        test_env = os.environ.copy()
        test_env["SHADOW_TEST_SECRET"] = "must-not-cross-launch"
        completed = subprocess.run(args, check=False, timeout=20, env=test_env)
    except subprocess.TimeoutExpired:
        print("FAIL: sandbox integration test timed out", file=sys.stderr)
        return 1
    finally:
        listener.close()
    server.join(timeout=2)
    if completed.returncode != 0:
        print("FAIL: sandbox exited with status %d" % completed.returncode, file=sys.stderr)
        return 1
    if server_error:
        print("FAIL: local proxy-endpoint listener: %s" % server_error[0], file=sys.stderr)
        return 1
    if received != [b"cgroup-bpf-smoke"]:
        print("FAIL: allowed proxy endpoint did not receive the expected test payload", file=sys.stderr)
        return 1
    print("PASS: configured proxy TCP connect allowed; other IPv4 and IPv6 connects denied")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
