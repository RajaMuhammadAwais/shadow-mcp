# Shadow-MCP: AI Agent Firewall for MCP Servers

Shadow-MCP is an early AI-agent security project for local MCP servers and developer tools, with a long-term target of Windows, macOS, and Linux. The full sandbox and eBPF enforcement stack is Linux-only; the explicit C++ HTTPS `CONNECT` proxy and its six-test CTest subset have also built and passed in GitHub Actions on macOS 15 ([CI run](https://github.com/RajaMuhammadAwais/shadow-mcp/actions/runs/49142398885)). Windows CI currently validates only the shared hostname and address-policy targets. The proxy uses default-deny hostname allowlists and IANA-informed destination screening. These components remain separate and are not a complete host firewall.

![Shadow-MCP threat story](docs/shadow-mcp-threat-story.gif)

The demo shows the intended threat boundary: a local MCP server attempts to read `~/.ssh/id_rsa` and connect to `evil.com`; Landlock denies the file access, the hostname policy denies the egress request, and structured decision-only JSONL records are emitted without logging secret contents.


## Security status and boundaries

The `shadow-mcp-run` launcher restricts filesystem paths to explicitly granted regular files and directories, denies filesystem-path writes, closes inherited descriptors numbered 3 and above, and starts the command with an empty environment. It requires Landlock ABI 3 or newer and seccomp support; when either required facility cannot be applied, it exits rather than launching the command without the requested controls.

The seccomp filter denies `socket()` requests for raw sockets, `AF_PACKET`, and `AF_UNIX`; it also denies `socketpair(AF_UNIX, ...)` and the `io_uring_setup`, `io_uring_enter`, and `io_uring_register` syscalls. It permits ordinary TCP and UDP socket creation. It does not inspect or restrict `connect()` destinations. Seccomp receives syscall argument values, not the memory addressed by pointer arguments, so this filter is not destination-level network enforcement. Direct network egress remains possible unless the separate cgroup eBPF wrapper is also used.

The proxy only mediates traffic from clients configured to use it. The optional `shadow-mcp-sandbox` wrapper attaches cgroup v2 `connect4` and `connect6` programs before releasing the command to execute. It permits only TCP connections to `127.0.0.1:<configured-port>`; other IPv4 and all IPv6 `connect()` attempts are denied. The proxy remains responsible for hostname policy. The wrapper uses exclusive cgroup attachment flags, checks the effective BPF chain, and refuses launch unless its own program is the sole effective filter for both hooks. It also checks whether the target identity can write `cgroup.procs` at any cgroup ancestor, since that could permit migration out of the protected subtree.

This is deliberately not a complete network firewall: unconnected UDP `sendto()` is not covered by connect hooks, and traffic through inherited or pre-connected standard descriptors is outside the filter. The wrapper preserves stdin/stdout/stderr. It passes only explicit proxy variables to the command, not the launcher's inherited environment. The proxy and launchers are separate; proxy environment settings are convenience, not enforcement. The optional wrapper requires cgroup v2, writable delegation, `cgroup.kill`, kernel BPF support, and the host privileges needed to load/attach programs. Unsupported or unqueryable effective BPF chains fail closed. A privileged host administrator can still change ancestor policies and is trusted.

Landlock's filesystem policy does not conceal filenames in readable directories: directory listing is allowed, while file contents are granted individually. Symlinks and special files receive no read grant. `--deny-read` excludes the selected path and matching inode (including hard-link aliases) from the rules it creates; it must be inside an `--allow-read` root. Paths outside every read root are denied by default. The launcher preserves stdin, stdout, and stderr. Data or access already carried through those streams is outside the path policy; a stream may refer to a pre-opened file or socket. Landlock does not restrict filesystem objects opened before enforcement, and seccomp does not revoke an already-open socket descriptor. Treat standard streams as explicit grants and do not connect them to sensitive files or unauthorized sockets.

This is an early research prototype, not a production security product. The kernel and launcher are trusted. Root, a compromised kernel, or a same-privilege attacker able to alter or debug the launcher are outside the protection boundary. The proxy binds to `127.0.0.1`, requires an explicit hostname allowlist, accepts HTTP/1.x `CONNECT` requests to TCP port 443, rejects IP literals and local names, screens common special-purpose destination ranges after DNS resolution, and emits structured JSONL to stdout or an optional private file. It does not decrypt TLS or inspect HTTPS request data. DNS resolution still uses synchronous `getaddrinfo()` and is not covered by the TCP connect-attempt timeout.

## Windows, macOS, and Linux support status

Cross-platform support remains incomplete. The default Linux build and CTest suite pass; live privileged cgroup/eBPF enforcement remains dependent on host delegation and is not implied by compile/test success. On macOS 15, GitHub Actions builds the explicit proxy and passes six CTest tests; this verifies that proxy build/test path only, not system-wide filtering, Network Extension enforcement, installation, signing, or notarization. On Windows, GitHub Actions builds the shared policy core and passes `policy_tests` and `address_policy_tests` on `windows-2025` ([CI run](https://github.com/RajaMuhammadAwais/shadow-mcp/actions/runs/49145585996)). This job does not build or test the proxy, tunnel, audit sink, native enforcement, or packages. The proxy and tunnel use POSIX networking and descriptor APIs; the audit sink uses Unix-specific file APIs. The launcher, Landlock, seccomp, cgroup v2, and eBPF components are Linux-specific. Do not treat proxy environment variables as system-wide enforcement.

The next Windows portability step is to extend build/test coverage from the shared policy core to the proxy, tunnel, and audit components after porting their platform-specific socket and file APIs. Then research and validate OS-specific enforcement separately. Windows work should first evaluate user-mode Windows Filtering Platform APIs before taking on a WFP callout driver and its driver build, test, signing, and distribution requirements. macOS system enforcement still requires a separate Network Extension design, entitlements, approval, and notarization; an unhandled transparent-proxy flow can proceed directly to its destination. Linux Landlock/eBPF remains Linux-only. Add per-OS packages only after install rules, runtime dependencies, and platform signing requirements are validated. See [the research notes](docs/research-notes.md) for primary sources and phased design constraints.

## Automatically discover runtime dependencies

The launcher can inspect an ELF command without executing it and grant the exact runtime files required by the dynamic loader:

```sh
./build/shadow-mcp-run --auto-deps \
  --allow-read /srv/agent-worktree \
  --deny-read /srv/agent-worktree/.env \
  --allow-exec /opt/agent/bin/agent \
  -- /opt/agent/bin/agent --serve
```

`--auto-deps` reads `PT_INTERP` and recursively follows `DT_NEEDED` metadata using static `readelf` inspection. It resolves only trusted loader locations and adds `/etc/ld.so.cache` when present. Missing, malformed, or unresolved dependencies stop the launch; the inspected executable is never run during discovery. The command still needs explicit project read roots and explicit policy exclusions. This is intentionally not a shortcut that grants `/usr`, `/lib`, `$HOME`, or writable directories.

## One-command MCP wrapper

For the common case, `bin/shadow-mcp` composes the broker, the Landlock/seccomp launcher, and the cgroup v2/eBPF connect guard:

```sh
bin/shadow-mcp wrap --allow-domain https://github.com \
  -- npx @modelcontextprotocol/server-github
```

The wrapper resolves PATH commands and simple shebang scripts, grants the current directory read-only by default, applies `--auto-deps`, and passes only the local proxy variables into the child. It requires a writable cgroup v2 root and the built `shadow-mcp-sandbox` helper; if those prerequisites are absent it refuses to run rather than silently falling back to a proxy-only or filesystem-only launch. Add `--allow-read` for additional project inputs and `--deny-read` for sensitive files.

## Use with Claude Desktop / Claude Code / Cursor

Replace `/opt/shadow-mcp` with the absolute checkout path and `/srv/project` with the project directory the MCP server needs to read. These snippets intentionally keep the GitHub domain narrow; add only domains required by the server. The JSON is ready for Claude Desktop's `claude_desktop_config.json`, Claude Code's project `.mcp.json`, or Cursor's MCP configuration:

```json
{
  "mcpServers": {
    "github-secure": {
      "command": "/opt/shadow-mcp/bin/shadow-mcp",
      "args": [
        "wrap",
        "--allow-domain",
        "https://github.com",
        "--allow-read",
        "/srv/project",
        "--deny-read",
        "/srv/project/.env",
        "--",
        "npx",
        "@modelcontextprotocol/server-github"
      ]
    }
  }
}
```

Cursor and Claude Code use the same `mcpServers` shape. If the server needs another endpoint, add another `--allow-domain` and its value before the `--` separator. The wrapper resolves `npx` and `/usr/bin/env node` shebangs to absolute interpreters before entering the empty-environment sandbox. The `shadow-mcp-sandbox` eBPF helper must be built, and the host must provide a writable delegated cgroup v2 root; otherwise the wrapper refuses to launch.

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

CTest runs the policy, address-policy, socket-compatibility, tunnel, and audit tests; Linux also adds ELF dependency tests. When Python 3 is available, it adds `proxy_smoke` and, on Linux, `proxy_fd_pressure` and `sandbox_smoke`. The audit tests check JSONL structure, interaction and policy correlation, queue-loss reporting, file permissions, rotation, unsafe targets, FIFO rejection, and pre-existing backup protection. The proxy smoke test checks stdout compatibility and the file sink. The sandbox test checks allowed and denied reads (including `.env` and SSH-key examples), path-based write denial, clean environment, descriptor closure, socket filters, and allowed TCP socket creation. With Python 3 and the optional eBPF build enabled, CTest also adds the privileged smoke test; it skips unless `SHADOW_CGROUP_ROOT` names a writable delegated cgroup v2 parent and the host permits BPF attach/query.

The Windows CI job currently validates only the shared policy core. To reproduce its build and test scope on a Windows runner with CMake and MSVC:

```powershell
cmake -S . -B build/windows -DSHADOW_ENABLE_CGROUP_EGRESS=OFF
cmake --build build/windows --config Release --parallel 2 --target policy_tests address_policy_tests
ctest --test-dir build/windows -C Release --output-on-failure -R "policy_tests|address_policy_tests"
```

The default build does not depend on libbpf or clang. To enable the optional cgroup egress wrapper, install the additional development tools and rebuild:

```sh
sudo apt-get install -y clang libbpf-dev pkg-config
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release -DSHADOW_ENABLE_CGROUP_EGRESS=ON
cmake --build build --parallel
```

Or build the proxy and selected tests directly with GCC or Clang:

```sh
g++ -std=c++17 -O2 -Wall -Wextra -Wpedantic -Wconversion -Iinclude \
  src/main.cpp src/proxy.cpp src/tunnel.cpp src/policy.cpp src/address_policy.cpp src/audit.cpp -pthread -o shadow-mcp-proxy
g++ -std=c++17 -O2 -Wall -Wextra -Wpedantic -Iinclude \
  tests/policy_test.cpp src/policy.cpp src/address_policy.cpp -o policy_tests
g++ -std=c++17 -O2 -Wall -Wextra -Wpedantic -Iinclude \
  tests/address_policy_test.cpp src/address_policy.cpp -o address_policy_tests
g++ -std=c++17 -O2 -Wall -Wextra -Wpedantic -Iinclude \
  tests/tunnel_test.cpp src/tunnel.cpp -pthread -o tunnel_tests
g++ -std=c++17 -O2 -Wall -Wextra -Wpedantic -Iinclude \
  tests/audit_test.cpp src/audit.cpp -pthread -o audit_tests
g++ -std=c++17 -O2 -Wall -Wextra -Wpedantic -Isrc \
  tests/socket_compat_test.cpp -o socket_compat_tests
./policy_tests
./address_policy_tests
./tunnel_tests
./audit_tests
./socket_compat_tests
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

Audit JSONL goes to stdout by default. To use a local rotating file sink, pass an absolute path:

```sh
mkdir -p "$HOME/.local/state/shadow-mcp"
./build/shadow-mcp-proxy --allowlist examples/allowlist.txt --port 8765 \
  --audit-file "$HOME/.local/state/shadow-mcp/audit.jsonl"
```

Each event records UTC time, event ID, per-client interaction ID, process ID and process-instance ID, action, result, normalized hostname, port, reason, and the matched allowlist rule when one exists. The logger does not record request headers, TLS payloads, credentials, client addresses, file contents, or environment values. Its bounded queue holds 1024 records. Queue overflow produces an `audit_event_loss` JSONL notice; write, flush, or rotation failures are reported to stderr and can leave the audit trail incomplete without changing the network policy decision. A failed rotation stops further writes to that sink rather than appending without bound.

The file sink requires an absolute path under a directory owned by the effective user or root that is not group/world writable. It rejects symlink and hard-link targets, appends records, sets the log and `.lock` sidecar to mode 0600, and takes an exclusive advisory lock for cooperating instances. Before rotation, existing backups are checked as singly linked regular files owned by the effective user and tightened to mode 0600. Rotation starts at 10 MiB and retains three backups. `fsync()` runs during flush, including graceful SIGINT/SIGTERM shutdown, but does not run after every event. DNS resolution remains synchronous, so a stalled resolver can delay shutdown and the final flush. Stdout can be collected by journald, but journal rate limiting and retention are configured by the host; the application cannot detect drops made by journald. Direct journald API integration is not implemented.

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

Replace the example runtime paths with paths present on the host. For a manual audit, use `readelf -l` and `readelf -d`; for the safer automated path, use `--auto-deps`. Do not run `ldd` on an untrusted executable: the [`ldd(1)` manual](https://man7.org/linux/man-pages/man1/ldd.1.html) warns that some implementations may execute it. The launcher does not grant `/usr`, `/lib`, a shell, or other runtime paths implicitly. Script-based commands still need their interpreter and runtime files granted. Every supplied path must exist and be absolute.

A `.env` file inside an allowed project root should be named with `--deny-read`, as in the example. SSH keys outside the allowed roots are denied by default; do not add the home directory or `.ssh` tree as a read root. If an SSH key is inside a granted root, deny that exact path or containing directory. When a sensitive path is excluded, its name may still appear in the listing of an allowed parent directory.

The environment passed to the command is empty, so variables such as `PATH`, `HOME`, `HTTP_PROXY`, and `HTTPS_PROXY` are absent. Nonstandard inherited file descriptors are closed. Standard input, output, and error remain open. Path-based file creation and modification are denied; access through a preserved, pre-opened standard stream is outside this guarantee. The launcher requires Landlock ABI 3 or newer because it needs truncate and cross-directory link/rename controls.

The seccomp filter is a limited syscall policy, not a network allowlist. It blocks the socket classes and io_uring syscalls listed above, but normal Internet-capable sockets and `connect()` calls are not denied. Do not use it alone as direct-egress protection.

## Restrict connect destinations with cgroup eBPF

Run the proxy separately, then start the egress wrapper with a writable cgroup v2 parent and a non-root agent UID. The launcher must have host permission to create the cgroup and attach/query BPF programs. It starts the child only after both filters are attached and the child has been placed in the new cgroup:

```sh
./build/shadow-mcp-proxy --allowlist examples/allowlist.txt --port 8765
sudo ./build/shadow-mcp-sandbox --cgroup-root /sys/fs/cgroup \
  --proxy-port 8765 --uid "$(id -u)" -- /opt/agent/bin/agent --serve
```

The command must be an absolute executable path. The child receives only the configured proxy environment variables; other launcher environment values are not inherited. These variables are a convenience, not the enforcement mechanism. The cgroup wrapper and `shadow-mcp-run` are composable but separate; `shadow-mcp-run` intentionally gives its child an empty environment, so when nesting it, configure the proxy through the agent's explicit configuration or command-line settings. `shadow-mcp-run` remains the filesystem/seccomp layer; the cgroup wrapper does not replace it.

The cgroup parent must be writable by the launcher, and the target identity must be unable to write `cgroup.procs` in any visible ancestor of that parent. The wrapper rejects a subtree-only cgroup mount so it can walk to the visible hierarchy root for this check. It also refuses launch if the effective BPF chain contains anything other than its own filter, if the kernel cannot query that chain, if `cgroup.kill` is unavailable, or if required BPF operations fail. It retains the filters if cleanup cannot prove the cgroup empty. This does not cover unconnected UDP `sendto()` or inherited/pre-connected standard descriptors; use a network namespace or another host firewall policy where those paths matter.

## Research and design

- [Research-backed architecture](ARCHITECTURE.md): threat model, trust boundaries, sourced design choices, implementation status, and roadmap.
- [Detailed design and acceptance criteria](DESIGN.md): component behavior, enforcement boundaries, and release checks.
- [Research notes and primary sources](docs/research-notes.md): MCP security, OWASP agentic risks, Landlock, seccomp, IANA address registries, HTTP CONNECT, and audit logging controls.

## Project status

Implemented: C++17 allowlist policy, loopback-only CONNECT proxy, address screening, connection limit, structured JSONL audit with stdout and protected rotating-file sinks, bounded-queue loss notices, event/process/interaction/policy correlation, policy and IPv4/IPv6 unit tests, TCP tunnel regression tests, proxy request/header and audit-sink smoke tests, Linux descriptor-pressure recovery, a Linux Landlock/seccomp launcher with static recursive ELF auto-dependency discovery, a fail-closed one-command wrapper, and an opt-in cgroup v2/eBPF wrapper that restricts connect-hook destinations. Not implemented: direct journald API integration, writable sandbox output grants, comprehensive filtering of unconnected UDP/inherited sockets, a network-namespace egress layer, fanotify monitoring, policy reload, GUI, or background service.

The code has not been externally audited. Privileged cgroup attach/traffic enforcement remains unverified on this sandbox because it cannot write the cgroup filesystem and lacks the required BPF capabilities; the CTest integration test is expected to skip without an explicitly delegated cgroup v2 parent.

## License

Released under the [MIT License](LICENSE).
