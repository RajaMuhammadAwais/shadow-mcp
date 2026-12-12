# Shadow-MCP / Agent Firewall architecture

A Linux-first layered design is the right starting point. **A local proxy alone is not a firewall**: an agent can ignore `HTTP_PROXY` and open a direct socket. This repository currently contains a C++ HTTPS `CONNECT` broker and a default-deny host policy. Filesystem sandboxing and kernel enforcement against proxy bypass are not implemented yet.

## Research findings that shape the design

- The official MCP security guidance treats local MCP servers as potentially risky code. It recommends showing the command, obtaining explicit consent, sandboxing local servers, and minimizing their filesystem and network access. [1]
- OWASP's Excessive Agency guidance recommends limiting functionality and permissions, enforcing complete mediation at downstream systems, and requiring user approval for high-impact actions. Logs and rate limits can limit damage, but they do not replace access control. [2]
- A 2025 MCP security study tested tool and file injection patterns, including agent over-reliance on tool descriptions. The firewall must therefore take authority from explicit user or host grants, not from a tool's own description. [3]
- Linux Landlock lets an unprivileged process restrict itself. Its rules apply to the current thread and future children, and supported rights depend on the kernel ABI. The launcher must probe capabilities and must not silently skip requested enforcement. [4]
- BPF LSM programs let privileged users attach mandatory access-control or audit policies to Linux security hooks. This is not a zero-configuration, cross-platform primitive. [5]
- Linux cgroup socket-address BPF programs provide `connect4` and `connect6` attachment points. These are candidates for blocking direct sockets from the agent's cgroup. [8]
- fanotify can make file permission decisions, but it has limitations such as missing some mmap-related activity and dropping events when its queue overflows. It should be treated as optional monitoring, not complete file telemetry. [6]
- HTTP `CONNECT` establishes a TCP tunnel and relays bytes in both directions. Without TLS interception, the proxy can make decisions about the requested hostname and port, but cannot inspect HTTPS application content. [7]

## Trust boundaries and threat model

The protected assets are developer secrets such as SSH keys, API tokens, cloud credentials, `.env` files, and source trees outside the agent's task. The untrusted component is a local MCP server or agent child process. The user or IDE supplies explicit policy grants. The kernel and launcher are part of the trusted computing base.

The firewall contains access; it does not classify whether an LLM instruction is malicious. It cannot remove prompt injection, but it can prevent a tool from reaching resources that were never granted. Root, a compromised kernel, or an attacker with privileges equivalent to the firewall operator are outside this design's protection boundary.

## Proposed architecture

```text
User / IDE
   |
   +--> shadowctl policy: allowed roots, read/write rights, approved hosts
           |
           +--> Launcher
           |      +--> construct a clean child environment
           |      +--> close inherited non-stdio file descriptors
           |      +--> apply Landlock filesystem rules before exec
           |      +--> deny direct egress with cgroup/network policy
           |
           +--> Audit sink: bounded queue, JSONL or journald, content redaction

Agent/MCP child -- broker-only route --> C++ local egress broker
                                              |
                                              +--> hostname/port allowlist
                                              +--> DNS resolution and address filtering
                                              +--> upstream TLS tunnel
```

### Filesystem access

Before each run, the launcher should validate the project roots and output directories. The default grant should be read-only access to the selected project. Write access should be a separate grant for selected output directories. `.env` files, SSH keys, cloud credential paths, and SSH-agent sockets should remain unavailable unless the user explicitly grants them. The launcher should construct a clean environment and close inherited file descriptors because filesystem paths are not the only way a child may receive access to a secret.

Apply Landlock before `execve` so the agent and its future children inherit the restrictions. Probe the Landlock ABI at runtime. If the requested policy cannot be applied, enforcement mode should fail instead of silently launching an unrestricted process. Path policy should use kernel path rules and directory file descriptors rather than string-prefix matching to reduce symlink and rename races. [4]

Evaluate fanotify as an additional audit or permission hook, not as the primary sandbox. The product must expose kernel configuration, filesystem behavior, event queue limits, and mmap blind spots. An event overflow should produce an explicit “monitoring incomplete” state. [6]

### Network access

The C++ broker binds to loopback, accepts only `CONNECT`, requires an explicit hostname allowlist, denies ports other than 443 by default, resolves the target as an absolute DNS name (not a search-list-relative name), rejects numeric address spellings and common non-global/special-purpose destination ranges, and avoids logging payloads. It connects to a screened resolved socket address rather than resolving the hostname a second time. Address-candidate connects share a deadline, but the system `getaddrinfo()` call is synchronous and is not bounded by that deadline. HTTPS content remains encrypted inside an ordinary CONNECT tunnel. [7] [9] [10]

**Preventing bypass requires kernel enforcement.** Launch the agent in an isolated cgroup or network namespace. A kernel guard should deny direct outbound sockets and allow connections only to the broker endpoint. Keep hostname policy in the broker; a socket-level rule is not a substitute for hostname authorization. Test IPv4, IPv6, DNS, child processes, inherited sockets, and attempts to escape the cgroup before claiming egress enforcement. Linux provides cgroup `connect4` and `connect6` hooks; BPF LSM and cgroup eBPF also require host support and privileges. Runtime capability checks and a documented fallback belong in the design. [5] [8]

Do not enable TLS interception by default. It changes local certificate trust, can conflict with certificate pinning, and changes the agent's trust assumptions. Implement hostname controls and kernel bypass prevention first. Treat payload inspection as a separate opt-in decision.

## Code design and policy behavior

The MVP separates policy matching, HTTP request parsing, connection handling, and audit output. `HostPolicy` normalizes and matches hostnames. Exact rules and `*.suffix` rules are supported; a wildcard does not include the suffix apex. The policy defaults to deny. CONNECT requests to ports other than 443 are denied. Common non-global and special-purpose resolved IP ranges are not relayed. The deny policy conservatively blocks some IPv6 ranges that contain globally reachable special-purpose exceptions.

Audit records currently contain a timestamp, action, host, port, and reason. The proxy does not log request bodies, credentials, headers, file contents, or environment variables. A production version still needs process identity, policy rule IDs, a durable log sink, restrictive file permissions, rotation, and dropped-event counters. Logs help identify suspicious behavior, but the policy or kernel layer must make the access decision. [2]

## Current implementation

- C++17 loopback-only HTTPS `CONNECT` proxy.
- Explicit exact and wildcard hostname allowlist with default-deny behavior.
- TCP port 443 restriction; strict and legacy numeric IP spellings, localhost, and mDNS names are rejected.
- Common non-global and special-purpose destinations are screened after DNS resolution.
- Bidirectional tunnel preserves TCP half-closes and bounds writes to non-reading peers.
- Completed request headers are capped; decision-only JSON Lines output and a concurrent connection limit are applied.
- Tests cover hostname/address policy, tunnel shutdown/backpressure, proxy request/header denials, and Linux descriptor-pressure recovery.

Not implemented: agent launcher, Landlock rules, cgroup/eBPF egress lock, fanotify monitoring, TLS decryption, policy reload, GUI, or persistent service. Setting proxy environment variables is convenience wiring, not enforcement.

## Implementation roadmap

1. **Current MVP:** proxy policy, TLS tunnel, audit, and tests.
2. **Landlock launcher:** explicit read/write roots, runtime ABI detection, clean environment, file-descriptor hygiene, and tests for read/write denial and symlink cases.
3. **Egress lock:** cgroup or network-namespace setup, direct IPv4/IPv6 egress denial, broker-only routing, and tests for DNS and child processes.
4. **Audit hardening:** JSONL or journald output, restrictive permissions, rotation, event-loss reporting, and process/policy correlation.
5. **Release readiness:** kernel compatibility matrix, malformed-request fuzzing, sanitizers, dependency/security review, threat-model review, and external assessment.

## Acceptance tests before claiming enforcement

- The sandboxed agent can read an allowed project file but cannot read planted `.env` or SSH-key files outside its grants.
- Symlink, rename, and child-process attempts cannot bypass denied reads or writes.
- Removing proxy environment variables does not let the agent reach the internet through direct IPv4 or IPv6 sockets.
- The broker denies disallowed hosts and ports, plus loopback, link-local, private, reserved, and metadata-service destinations.
- Unsupported kernel features produce an explicit error instead of an unrestricted fallback.
- Audit records decisions without content or secrets and makes event loss visible.

## References

[1]: https://modelcontextprotocol.io/docs/2025-11-25/tutorials/security/security_best_practices "MCP Security Best Practices, 2025-11-25"
[2]: https://genai.owasp.org/llmrisk/llm062025-excessive-agency/ "OWASP LLM06:2025 Excessive Agency"
[3]: https://arxiv.org/html/2508.12538v1 "Systematic Analysis of MCP Security"
[4]: https://docs.kernel.org/userspace-api/landlock.html "Linux Kernel Landlock Documentation"
[5]: https://docs.kernel.org/bpf/prog_lsm.html "Linux Kernel BPF LSM Programs"
[6]: https://man7.org/linux/man-pages/man7/fanotify.7.html "fanotify Manual Page"
[7]: https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Methods/CONNECT "MDN CONNECT Method Reference"
[8]: https://docs.kernel.org/bpf/libbpf/program_types.html "Linux Kernel BPF Program Types and Cgroup Connect Hooks"
[9]: https://www.iana.org/assignments/iana-ipv4-special-registry "IANA IPv4 Special-Purpose Address Registry"
[10]: https://www.iana.org/assignments/iana-ipv6-special-registry "IANA IPv6 Special-Purpose Address Registry"
