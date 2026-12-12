# Shadow-MCP: AI Agent Firewall for MCP Servers

Shadow-MCP is a Linux-first **AI agent security** project for local MCP servers and developer tools. It currently provides a C++ HTTPS `CONNECT` proxy with default-deny hostname allowlists and IANA-informed destination screening. The longer-term design adds Linux Landlock filesystem sandboxing and cgroup eBPF egress enforcement. This is an early research prototype: the proxy alone is not a complete or bypass-resistant firewall.

**Search terms:** MCP security, Model Context Protocol security, AI agent firewall, local MCP server sandbox, Linux security, C++ HTTPS proxy, SSRF protection, eBPF, Landlock.

## Security status

The current proxy only mediates traffic from clients configured to use it. An agent can ignore `HTTP_PROXY` or `HTTPS_PROXY` and open direct sockets. Filesystem access controls, an agent launcher, and kernel-enforced egress restrictions are not implemented. Do not rely on this prototype to protect secrets on a production workstation.

The proxy binds to `127.0.0.1`, requires an explicit hostname allowlist, accepts HTTP/1.x `CONNECT` requests to TCP port 443, rejects IP literals and local names, screens common special-purpose destination ranges after DNS resolution, and writes decision-only JSON Lines to stdout. It does not decrypt TLS, inspect HTTPS request data, or log credentials. DNS resolution still uses synchronous `getaddrinfo()` and is not covered by the TCP connect-attempt timeout.

## Build and test

On Ubuntu or Debian, install CMake, a C++ compiler, and Python 3:

```sh
sudo apt-get update
sudo apt-get install -y cmake g++ python3
```

CMake 3.16 or later and a C++17 compiler are required. Configure and build the project, then run its tests with CTest:

```sh
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build --parallel
ctest --test-dir build --output-on-failure
```

CTest runs the C++ policy, address-policy, and tunnel tests. When Python 3 is available, it also runs the proxy smoke test and, on Linux, the file-descriptor-pressure recovery test.

Or build directly with GCC or Clang:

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

## Run the local MCP security proxy

Edit `examples/allowlist.txt` for the agent's specific task. Add only required hostnames. Then start the proxy:

```sh
./shadow-mcp-proxy --allowlist examples/allowlist.txt --port 8765
```

Point a compatible client at the proxy:

```sh
HTTPS_PROXY=http://127.0.0.1:8765 HTTP_PROXY=http://127.0.0.1:8765 your-agent-command
```

This environment-variable setup is convenience wiring, not enforcement. The client can bypass it by opening a direct network socket.

## Research and design

- [Research-backed architecture](ARCHITECTURE.md): threat model, trust boundaries, sourced design choices, and roadmap.
- [Detailed design and acceptance criteria](DESIGN.md): component behavior, enforcement milestones, and release checks.
- [Research notes and primary sources](docs/research-notes.md): MCP security, OWASP agentic risks, Linux kernel controls, IANA address registries, and HTTP CONNECT.

## Project status

Implemented: C++17 allowlist policy, loopback-only CONNECT proxy, address screening, connection limit, decision-only audit, policy and IPv4/IPv6 unit tests, TCP tunnel regression tests, proxy request/header smoke tests, and Linux descriptor-pressure recovery test. Not implemented: Landlock filesystem sandbox, cgroup/eBPF direct-egress prevention, fanotify monitoring, policy reload, GUI, or background service.

Built and tested in an ARM64 Linux sandbox. The code is not yet a production security product and has not been externally audited.

## License

Released under the [MIT License](LICENSE).
