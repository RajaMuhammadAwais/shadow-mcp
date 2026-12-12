#!/usr/bin/env python3
import resource
import socket
import subprocess
import sys
import tempfile
import time


def limit_descriptors():
    resource.setrlimit(resource.RLIMIT_NOFILE, (16, 16))


def wait_for_listener(port, timeout=5.0):
    deadline = time.monotonic() + timeout
    last_error = None
    while time.monotonic() < deadline:
        try:
            return socket.create_connection(("127.0.0.1", port), timeout=0.5)
        except OSError as exc:
            last_error = exc
            time.sleep(0.05)
    raise RuntimeError(f"proxy did not start: {last_error}")


def read_response(sock):
    sock.settimeout(3)
    response = bytearray()
    while b"\r\n\r\n" not in response and len(response) < 4096:
        chunk = sock.recv(1024)
        if not chunk:
            break
        response.extend(chunk)
    return bytes(response)


def main():
    binary = sys.argv[1]
    with tempfile.NamedTemporaryFile("w", delete=False) as policy:
        policy.write("allowed.example\n")
        policy_path = policy.name

    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]

    proc = subprocess.Popen(
        [binary, "--allowlist", policy_path, "--port", str(port)],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        preexec_fn=limit_descriptors,
    )
    clients = []
    try:
        ready = wait_for_listener(port)
        ready.close()
        time.sleep(0.1)

        for _ in range(14):
            try:
                clients.append(socket.create_connection(("127.0.0.1", port), timeout=1))
            except OSError:
                time.sleep(0.03)
        if len(clients) < 12:
            raise RuntimeError(f"could not establish enough slow clients to exercise descriptor pressure: {len(clients)}")

        time.sleep(0.2)
        for client in clients:
            client.close()
        clients.clear()

        deadline = time.monotonic() + 5.0
        response = b""
        while time.monotonic() < deadline:
            if proc.poll() is not None:
                raise RuntimeError(f"proxy exited under descriptor pressure: {proc.returncode}")
            try:
                with socket.create_connection(("127.0.0.1", port), timeout=0.5) as client:
                    client.sendall(b"not a CONNECT request\r\n\r\n")
                    response = read_response(client)
                if response.startswith(b"HTTP/1.1 400"):
                    break
            except OSError:
                time.sleep(0.05)
        if not response.startswith(b"HTTP/1.1 400"):
            raise RuntimeError(f"listener did not recover after EMFILE; response={response!r}")
    finally:
        for client in clients:
            client.close()
        proc.terminate()
        try:
            stdout, stderr = proc.communicate(timeout=3)
        except subprocess.TimeoutExpired:
            proc.kill()
            stdout, stderr = proc.communicate()
        import os
        os.unlink(policy_path)

    if "accept4 temporarily unavailable" not in stderr:
        raise RuntimeError(f"test did not observe EMFILE/ENFILE handling; stderr={stderr!r}; stdout={stdout!r}")
    print("PASS: listener survived descriptor exhaustion and recovered after client sockets closed")


if __name__ == "__main__":
    main()
