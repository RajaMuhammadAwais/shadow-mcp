# Shadow-MCP: AI Agent Firewall for MCP Servers

Shadow-MCP is a Linux-first AI agent security project for local MCP servers and developer tools. It provides a C++ HTTPS `CONNECT` proxy with default-deny hostname allowlists and IANA-informed destination screening. It now also includes an optional Linux launcher that applies read-only Landlock filesystem rules and a seccomp filter to one command and its descendants. These pieces are not yet joined into a complete, bypass-resistant host firewall.

**Search terms:** MCP security, Model Context Protocol security, AI agent firewall, local MCP server sandbox, Linux security, C++ HTTPS proxy, SSRF protection, eBPF, Landlock.

## Security status and boundaries

The Linux launcher restricts filesystem paths to explicitly granted regular files and directories, denies filesystem-path writes, closes inherited descriptors numbered 3 and above, and starts the command with an empty environment. It requires Landlock ABI 3 or newer and seccomp support; when either required facility cannot be applied, it exits rather than launching the command without the requested controls.

The seccomp filter denies `socket()` requests for raw sockets, `AF_PACKET`, and `AF_UNIX`; it also denies `socketpair(AF_UNIX, ...)` and the `io_uring_setup`, `io_uring_enter`, and `io_uring_register` syscalls. It permits ordinary TCP and UDP socket creation. It does not inspect or restrict `connect()` destinations. Seccomp receives syscall argument values, not the memory addressed by pointer arguments, so this filter is not destination-level network enforcement. Direct network egress remains possible.

The proxy only mediates traffic from clients configured to use it. An agent can ignore `HTTP_PROXY` or `HTTPS_PROXY` and open direct sockets. The launcher and proxy are separate commands; the launcher does not automatically configure or force the proxy. Host-level egress enforcement still needs a separate network-namespace or cgroup/eBPF policy.

Landlock's filesystem policy does not conceal filenames in readable directories: directory listing is allowed, while file contents are granted individually. Symlinks and special files receive no read grant. `--deny-read` excludes the selected path and matching inode (including hard-link aliases) from the rules it creates; it must be inside an `--allow-read` root. Paths outside every read root are denied by default. The launcher preserves stdin, stdout, and stderr. Data or access already carried through those streams is outside the path policy; a stream may refer to a pre-opened file or socket. Landlock does not restrict filesystem objects opened before enforcement, and seccomp does not revoke an already-open socket descriptor. Treat standard streams as explicit grants and do not connect them to sensitive files or unauthorized sockets.

This is an early research prototype, not a production security product. The kernel and launcher are trusted. Root, a compromised kernel, or a same-privilege attacker able to alter or debug the launcher are outside the protection boundary. The proxy binds to `127.0.0.1`, requires an explicit hostname allowlist, accepts HTTP/1.x `CONNECT` requests to TCP port 443, rejects IP literals and local names, screens common special-purpose destination ranges after DNS resolution, and writes decision-only JSON Lines to stdout. It does not decrypt TLS or inspect HTTPS request data. DNS resolution still uses synchronous `getaddrinfo()` and is not covered by the TCP connect-attempt timeout.

## Build and test

On Ubuntu or Debian, install CMake, a C++ compiler, and Python 3:

```sh
sudo apt-get update
sudo apt-get install -y cmake g++ python3
```

CMake 3.16 or later and a C++17 compiler are required. Configure, build, and test with CTest:

```sh
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build --parallel
ctest --test-dir build --output-on-failure
```

CTest runs the policy, address-policy, and tunnel tests. When Python 3 is available, it also runs the proxy smoke test and, on Linux, the file-descriptor-pressure and sandbox smoke tests. The sandbox test checks allowed and denied reads (including `.env` and SSH-key examples), path-based write denial, clean environment, descriptor closure, socket filters, and allowed TCP socket creation.

Or build the proxy and its unit tests directly with GCC or Clang:

```sh
g++ -std=c++17 -O2 -Wall -Wextra -Wpedantic -Wconversion -Iinclude \
  src/main.cpp src/proxy.cpp src/tunnel.cpp src/policy.cpp src/address_policy.cpp -pthread -o shadow-mcp-proxy
g++ -std=c++17 -O2 -Wall -Wextra -Wpedantic -Iinclude \
  tests/policy_test.cpp src/policy.cpp src/address_policy.cpp -o policy_tests
g++ -std=c++17 -O2 -Wall -Wextra -Wpedantic -Iinclude \
  tests/address_policy_test.cpp src/address_policy.cpp -o address_policy_tests
g++ -std=c++17 -O2 -Wall -Wextra -Wpedantic -Iinclude \
  tests/tunnel_test.cpp src/tunnel.cpp -pthread -o tunnel_tests
./policy_tests
./address_policy_tests
./tunnel_tests
python3 tests/proxy_smoke.py ./shadow-mcp-proxy
# Linux-only: exercise recovery after file-descriptor exhaustion.
python3 tests/proxy_fd_pressure.py ./shadow-mcp-proxy
```

The sandbox launcher is built by CMake on Linux as `build/shadow-mcp-run`. Check host support with:

```sh
./build/shadow-mcp-run --check
```

The current test host is AArch64 Linux with Landlock ABI 7. The smoke test also passes on that host. Other distributions and kernels must be checked with `--check` and the full test suite.

## Run the local MCP security proxy

Edit `examples/allowlist.txt` for the agent's specific task. Add only required hostnames. Then start the proxy:

```sh
./build/shadow-mcp-proxy --allowlist examples/allowlist.txt --port 8765
```

Point a compatible client at the proxy:

```sh
HTTPS_PROXY=http://127.0.0.1:8765 HTTP_PROXY=http://127.0.0.1:8765 your-agent-command
```

This environment-variable setup is convenience wiring, not enforcement. The client can bypass it by opening a direct network socket.

## Run one command in the Linux sandbox

The launcher accepts absolute paths. `--allow-read` grants directory listing and read access to regular files beneath a root, except paths supplied with `--deny-read`. It does not grant writes. `--allow-exec` grants execution to one exact regular file. The command executable must also appear in `--allow-exec`.

```sh
./build/shadow-mcp-run \
  --allow-read /srv/agent-worktree \
  --deny-read /srv/agent-worktree/.env \
  --allow-exec /opt/agent/bin/agent \
  --allow-exec /actual/path/to/the-ELF-interpreter \
  --allow-read /actual/path/to/required-library.so \
  -- /opt/agent/bin/agent --serve
```

Replace the example runtime paths with paths present on the host. Use `readelf -l /opt/agent/bin/agent` to find its ELF interpreter and `readelf -d /opt/agent/bin/agent` to inspect its direct `DT_NEEDED` entries. Do not run `ldd` on an untrusted executable: the [`ldd(1)` manual](https://man7.org/linux/man-pages/man1/ldd.1.html) warns that some implementations may execute it. Resolve and inspect dependencies with static tools, then grant the interpreter with `--allow-exec` and each required library with `--allow-read`. Repeat the inspection for dependencies of those libraries. The dynamic loader may also need exact read grants for loader inputs such as `/etc/ld.so.cache`, as described in [`ld.so(8)`](https://man7.org/linux/man-pages/man8/ld.so.8.html). The launcher does not discover dependencies or grant `/usr`, `/lib`, a shell, or other runtime paths implicitly. Script-based commands also need their interpreter and runtime files granted. Every supplied path must exist and be absolute.

A `.env` file inside an allowed project root should be named with `--deny-read`, as in the example. SSH keys outside the allowed roots are denied by default; do not add the home directory or `.ssh` tree as a read root. If an SSH key is inside a granted root, deny that exact path or containing directory. When a sensitive path is excluded, its name may still appear in the listing of an allowed parent directory.

The environment passed to the command is empty, so variables such as `PATH`, `HOME`, `HTTP_PROXY`, and `HTTPS_PROXY` are absent. Nonstandard inherited file descriptors are closed. Standard input, output, and error remain open. Path-based file creation and modification are denied; access through a preserved, pre-opened standard stream is outside this guarantee. The launcher requires Landlock ABI 3 or newer because it needs truncate and cross-directory link/rename controls.

The seccomp filter is a limited syscall policy, not a network allowlist. It blocks the socket classes and io_uring syscalls listed above, but normal Internet-capable sockets and `connect()` calls are not denied. Do not use it as direct-egress protection.

## Research and design

- [Research-backed architecture](ARCHITECTURE.md): threat model, trust boundaries, sourced design choices, implementation status, and roadmap.
- [Detailed design and acceptance criteria](DESIGN.md): component behavior, enforcement boundaries, and release checks.
- [Research notes and primary sources](docs/research-notes.md): MCP security, OWASP agentic risks, Landlock, seccomp, IANA address registries, and HTTP CONNECT.

## Project status

Implemented: C++17 allowlist policy, loopback-only CONNECT proxy, address screening, connection limit, decision-only audit, policy and IPv4/IPv6 unit tests, TCP tunnel regression tests, proxy request/header smoke tests, Linux descriptor-pressure recovery, and a Linux Landlock/seccomp launcher with an integration test. Not implemented: writable sandbox output grants, automatic runtime dependency discovery, automatic proxy integration, cgroup/eBPF or network-namespace egress prevention, fanotify monitoring, policy reload, GUI, or background service.

The launcher, proxy, and tests compiled and all six CTest cases passed on the current AArch64 Linux sandbox. The code has not been externally audited.

## License

Released under the [MIT License](LICENSE).
