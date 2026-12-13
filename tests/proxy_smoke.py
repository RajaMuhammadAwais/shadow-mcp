#!/usr/bin/env python3
import json
import os
import socket
import stat
import subprocess
import sys
import tempfile
import time

binary = os.path.abspath(sys.argv[1])


def free_port():
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        return probe.getsockname()[1]


def request(port, payload):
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


def request_in_chunks(port, first, second):
    with socket.create_connection(("127.0.0.1", port), timeout=1) as client:
        client.settimeout(2)
        client.sendall(first.encode("ascii"))
        time.sleep(0.1)
        client.sendall(second.encode("ascii"))
        return client.recv(4096).decode("ascii", errors="replace")


def stop_proxy(proc):
    proc.terminate()
    try:
        return proc.communicate(timeout=5)
    except subprocess.TimeoutExpired:
        proc.kill()
        return proc.communicate()


with tempfile.TemporaryDirectory(prefix="shadow-proxy-smoke-") as directory:
    policy_path = os.path.join(directory, "allowlist.txt")
    with open(policy_path, "w", encoding="utf-8") as policy:
        policy.write("allowed.example\n")

    port = free_port()
    proc = subprocess.Popen(
        [binary, "--allowlist", policy_path, "--port", str(port)],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        denied = request(port, "CONNECT not-allowed.example:443 HTTP/1.1\r\nHost: not-allowed.example\r\n\r\n")
        assert denied.startswith("HTTP/1.1 403"), denied

        wrong_port = request(port, "CONNECT allowed.example:80 HTTP/1.1\r\nHost: allowed.example\r\n\r\n")
        assert wrong_port.startswith("HTTP/1.1 403"), wrong_port

        tab_delimited = request(port, "CONNECT\tnot-allowed.example:443\tHTTP/1.1\r\nHost: not-allowed.example\r\n\r\n")
        assert tab_delimited.startswith("HTTP/1.1 403"), tab_delimited

        extra_request_token = request(port, "CONNECT not-allowed.example:443 HTTP/1.1 extra\r\n\r\n")
        assert extra_request_token.startswith("HTTP/1.1 400"), extra_request_token

        invalid_port = request(port, "CONNECT not-allowed.example:abc HTTP/1.1\r\n\r\n")
        assert invalid_port.startswith("HTTP/1.1 400"), invalid_port

        oversized_port = request(port, "CONNECT not-allowed.example:999999 HTTP/1.1\r\n\r\n")
        assert oversized_port.startswith("HTTP/1.1 400"), oversized_port

        malformed = request(port, "CONNECT 127.0.0.1:443 HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
        assert malformed.startswith("HTTP/1.1 400"), malformed

        for numeric_host in ("127.1", "0177.0.0.1", "0x7f000001", "134744072"):
            numeric = request(port, f"CONNECT {numeric_host}:443 HTTP/1.1\r\nHost: {numeric_host}\r\n\r\n")
            assert numeric.startswith("HTTP/1.1 400"), (numeric_host, numeric)

        header_limit = 16 * 1024
        header_prefix = "CONNECT not-allowed.example:443 HTTP/1.1\r\nX: "
        exact_header = header_prefix + "a" * (header_limit - len(header_prefix) - 4) + "\r\n\r\n"
        exact = request(port, exact_header)
        assert exact.startswith("HTTP/1.1 403"), exact

        oversized_header = request_in_chunks(port, header_prefix + "a" * 16000, "a" * 400 + "\r\n\r\n")
        assert oversized_header.startswith("HTTP/1.1 400"), oversized_header

        oversized = request(port, "X" * 17000)
        assert oversized.startswith("HTTP/1.1 400"), oversized
    finally:
        stdout, stderr = stop_proxy(proc)
        if proc.returncode != 0:
            raise RuntimeError(f"default-stdout proxy exited unexpectedly ({proc.returncode}): {stderr}\n{stdout}")

    stdout_records = [json.loads(line) for line in stdout.splitlines() if line.strip()]
    assert stdout_records, f"default stdout sink emitted no JSONL records: {stderr}"
    assert all(record["schema_version"] == 1 for record in stdout_records)
    assert all({"time", "event_id", "interaction_id", "process_id", "process_instance_id", "action", "result", "reason", "policy_rule"} <= record.keys()
               for record in stdout_records)
    denied_record = next(record for record in stdout_records if record.get("host") == "not-allowed.example")
    assert denied_record["action"] == "proxy_connect" and denied_record["result"] == "deny"
    assert denied_record["reason"] == "host_not_allowlisted" and denied_record["policy_rule"] is None
    malformed_host_records = [record for record in stdout_records
                              if record["reason"] == "connect_only_and_dns_hostname_required"]
    assert malformed_host_records and all(record["host"] == "" and record["port"] == 0
                                          for record in malformed_host_records)

    audit_path = os.path.join(directory, "audit.jsonl")
    audit_port = free_port()
    file_proc = subprocess.Popen(
        [binary, "--allowlist", policy_path, "--port", str(audit_port), "--audit-file", audit_path],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        response = request(audit_port, "CONNECT not-allowed.example:443 HTTP/1.1\r\nHost: not-allowed.example\r\n\r\n")
        assert response.startswith("HTTP/1.1 403"), response
    finally:
        file_stdout, file_stderr = stop_proxy(file_proc)
        if file_proc.returncode != 0:
            raise RuntimeError(f"file-sink proxy exited unexpectedly ({file_proc.returncode}): {file_stderr}\n{file_stdout}")

    assert file_stdout == "", f"--audit-file unexpectedly emitted audit records on stdout: {file_stdout}"
    with open(audit_path, encoding="utf-8") as audit_file:
        records = [json.loads(line) for line in audit_file if line.strip()]
    assert len(records) == 1, records
    assert records[0]["action"] == "proxy_connect" and records[0]["result"] == "deny"
    assert records[0]["interaction_id"].startswith(f"{records[0]['process_id']}:")
    assert stat.S_IMODE(os.stat(audit_path).st_mode) == 0o600
    lock_path = audit_path + ".lock"
    assert stat.S_IMODE(os.stat(lock_path).st_mode) == 0o600

print("PASS: proxy policy, limits, structured stdout/file JSONL, correlation, permissions, and graceful flush")
