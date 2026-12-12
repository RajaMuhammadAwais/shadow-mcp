#!/usr/bin/env python3
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path

launcher = os.path.abspath(sys.argv[1])
child = os.path.abspath(sys.argv[2])


def runtime_profile(binary):
    """Discover this test binary's exact dynamic loader and shared libraries."""
    readelf = subprocess.run(["readelf", "-l", binary], text=True, capture_output=True)
    if readelf.returncode != 0:
        raise RuntimeError(f"readelf failed for {binary}: {readelf.stderr}")
    interpreter_match = re.search(r"Requesting program interpreter:\s*([^\]\s]+)", readelf.stdout)
    if not interpreter_match:
        raise RuntimeError(f"no ELF program interpreter found for {binary}")
    interpreter = os.path.realpath(interpreter_match.group(1))

    ldd = subprocess.run(["ldd", binary], text=True, capture_output=True)
    if ldd.returncode != 0:
        raise RuntimeError(f"ldd failed for {binary}: {ldd.stderr}")
    libraries = set()
    for line in ldd.stdout.splitlines():
        match = re.search(r"=>\s+(/\S+)", line)
        if match:
            candidate = match.group(1)
        else:
            match = re.match(r"\s*(/\S+)\s+\(", line)
            if not match:
                continue
            candidate = match.group(1)
        if os.path.exists(candidate):
            libraries.add(os.path.realpath(candidate))
    if not libraries:
        raise RuntimeError(f"ldd did not report any existing shared libraries for {binary}")
    ld_cache = Path("/etc/ld.so.cache")
    if ld_cache.exists():
        libraries.add(str(ld_cache.resolve()))
    return sorted(libraries), interpreter


def require_success(command, *, env=None, pass_fds=()):
    result = subprocess.run(command, text=True, capture_output=True, env=env, pass_fds=pass_fds)
    if result.returncode != 0:
        raise AssertionError(
            f"command failed ({result.returncode}): {command}\nstdout={result.stdout}\nstderr={result.stderr}"
        )


check = subprocess.run([launcher, "--check"], text=True, capture_output=True)
if check.returncode == 77:
    print(f"SKIP: sandbox kernel support unavailable: {check.stderr.strip()}")
    sys.exit(77)
if check.returncode != 0:
    raise RuntimeError(f"sandbox --check failed unexpectedly: {check.stderr}")

read_libraries, interpreter = runtime_profile(child)
with tempfile.TemporaryDirectory(prefix="shadow-mcp-sandbox-") as temporary:
    root = Path(temporary) / "workspace"
    root.mkdir()
    safe_file = root / "source.txt"
    safe_file.write_text("safe input\n", encoding="utf-8")
    env_file = root / ".env"
    env_file.write_text("API_TOKEN=not-for-the-agent\n", encoding="utf-8")
    ssh_dir = root / ".ssh"
    ssh_dir.mkdir()
    ssh_key = ssh_dir / "id_ed25519"
    ssh_key.write_text("test key material\n", encoding="utf-8")
    alias_file = root / "renamed-sensitive-copy"
    os.link(env_file, alias_file)
    outside_secret = Path(temporary) / "outside-secret.txt"
    outside_secret.write_text("outside secret\n", encoding="utf-8")
    symlink = root / "outside-link"
    symlink.symlink_to(outside_secret)
    new_file = root / "new-file.txt"

    base = [launcher, "--allow-read", str(root), "--deny-read", str(env_file),
            "--deny-read", str(ssh_dir)]
    for library in read_libraries:
        base.extend(["--allow-read", library])
    base.extend(["--allow-exec", child, "--allow-exec", interpreter])

    def run_probe(*args, env=None, pass_fds=()):
        require_success(base + ["--", child, *args], env=env, pass_fds=pass_fds)

    proxy_base = [launcher, "--proxy-url", "http://127.0.0.1:8765"] + base[1:]
    require_success(proxy_base + ["--", child, "proxy-environment", "http://127.0.0.1:8765"])

    run_probe("read", str(safe_file))
    run_probe("read-denied", str(env_file))
    run_probe("read-denied", str(alias_file))
    run_probe("read-denied", str(ssh_key))
    run_probe("read-denied", str(symlink))
    run_probe("read-denied", str(outside_secret))
    run_probe("write-denied", str(safe_file))
    run_probe("create-denied", str(new_file))
    run_probe("raw-socket-denied")
    run_probe("packet-socket-denied")
    run_probe("unix-socket-denied")
    run_probe("unix-socketpair-denied")
    run_probe("tcp-socket-allowed")

    test_env = os.environ.copy()
    test_env["SHADOW_TEST_SECRET"] = "must-not-cross-exec"
    run_probe("clean-environment", env=test_env)

    with tempfile.TemporaryFile() as inherited:
        inherited_fd = inherited.fileno()
        run_probe("fd-closed", str(inherited_fd), env=test_env, pass_fds=(inherited_fd,))

print("PASS: Landlock read/exclusion/write policy and seccomp socket policy")
