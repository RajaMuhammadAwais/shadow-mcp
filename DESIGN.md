# Shadow-MCP / Agent Firewall: design

## Decision

Build a Linux-first, local agent sandbox with two distinct enforcement planes. A launcher applies kernel filesystem restrictions to the untrusted agent process tree. A separate network broker evaluates outbound destinations. A kernel policy must prevent the agent from bypassing that broker. The first implementation in this repository is the broker and its policy core only; it is not yet a complete host firewall.

A localhost HTTP proxy by itself is not a security boundary. An agent process can ignore `HTTP_PROXY` and create sockets directly. The prototype logs that its proxy received a request, but cannot report or stop direct socket attempts. The next enforcement stage must launch agents into an isolated cgroup/network namespace or attach a cgroup eBPF connect policy so only the local broker is reachable. Do not claim enforcement until bypass tests pass.

## Threat model

Protect developer secrets and selected project files from an untrusted or compromised local MCP server/agent subprocess. Threats include a tool reading files outside its task scope, a malicious tool sending data to an unapproved domain, DNS rebinding or SSRF through the proxy, and accidental over-broad access. Assume the kernel and the firewall launcher are trusted. A same-user attacker that can ptrace or alter the firewall, a compromised kernel, root, or a process with equivalent privileges is outside the prototype's protection boundary.

The firewall does not determine whether an LLM instruction is malicious. It enforces resource boundaries chosen by the user or host. It does not inspect encrypted HTTPS payloads, inspect MCP tool semantics, secure OAuth flows by itself, or guarantee that an allowlisted service will handle data safely.

## Proposed production architecture

```text
User / IDE
   |
   +--> shadowctl policy (explicit roots, read/write grants, host grants)
           |
           +--> Launcher: validate config, resolve executable, close inherited FDs
           |      +--> Landlock: restrict filesystem access for child and descendants
           |      +--> cgroup/network namespace policy: force egress through broker
           |      +--> exec agent/MCP child with narrowly constructed environment
           |
           +--> Audit service: bounded event queue, JSONL or journald, redaction

Agent child -- allowed loopback proxy only --> C++ egress broker
                                                   |
                                                   +--> hostname/port policy
                                                   +--> DNS resolution and public-IP checks
                                                   +--> outbound TCP tunnel
```

### Process and filesystem boundary

Use a launcher that owns process creation. Construct a clean environment rather than inheriting all environment variables. Do not copy API keys, SSH agent sockets, cloud credentials, or arbitrary shell startup variables into the child unless explicitly granted. Close nonstandard inherited file descriptors. Preserve only the descriptors needed for stdio and the audit/control channel.

Apply Landlock before `execve` so the restrictions apply to the agent and its future children. Grant only the project tree and explicitly selected runtime paths. A read-only project is the default; writable output directories are separate explicit grants. Probe the Landlock ABI and supported rights at runtime. If the requested policy cannot be enforced, fail closed for enforcement mode rather than silently running unsandboxed. Landlock is access control, not full read telemetry. Use its audit logging or a separate monitoring layer where supported.

Use fanotify only as an optional event/permission monitor for cases that need file-level decision/audit data. It depends on kernel configuration and has blind spots, including mmap-related activity and filesystem-specific behavior. Queue overflow must be surfaced as loss of visibility, never reported as a clean audit stream. Landlock remains the primary unprivileged file boundary.

### Network boundary

The egress broker binds only to loopback and accepts CONNECT for TCP port 443. The current prototype requires an explicit hostname allowlist, rejects strict and legacy numeric IP spellings and local names, resolves the hostname as an absolute DNS name, screens common non-global and special-purpose destination ranges, connects to the vetted resolved sockaddr, and relays bytes without decrypting TLS. The tunnel preserves half-closes and bounds writes to a non-reading peer. Policy decisions are emitted as JSON Lines without payloads or credentials. The address filter uses a conservative subset of IANA registry semantics; it is not a complete routability oracle. DNS uses synchronous `getaddrinfo()` and can exceed the TCP connect-attempt deadline.

Production must add a kernel guard around the agent cgroup so direct sockets are denied and only the broker endpoint can be reached. Linux cgroup socket-address BPF programs provide connect4/connect6 hooks for per-destination address/port decisions; the proxy remains the layer that understands hostnames. A design must handle DNS inside the broker, IPv4 and IPv6, process descendants, IPv6 escape paths, inherited sockets, and the agent's ability to move out of the cgroup. Do not rely on proxy environment variables alone.

Do not install a TLS interception certificate by default. A normal CONNECT proxy sees the requested host/port and forwards an opaque encrypted stream. TLS interception changes the trust model, can break certificate pinning, and requires a separate explicit product decision.

### Policy and audit

Policy is default-deny and declarative. Host patterns use exact DNS names or `*.suffix`, where the wildcard excludes the suffix apex. File permissions use explicit roots and rights rather than string matching on path prefixes. Resolve paths to directory file descriptors and use kernel path restrictions to reduce symlink and rename races.

Audit records contain time, action, process identity when available, canonical destination/path identity, policy rule, decision, and reason. Never log file contents, HTTP bodies, authorization headers, proxy credentials, or environment values. Use a bounded queue with counters for dropped records, durable writes, rotation, and restrictive permissions. In enforcement mode, queue failure must not turn a deny into an allow.

## Prototype behavior

`shadow-mcp-proxy` implements a small HTTP/1.x CONNECT proxy. It binds to `127.0.0.1`, requires an allowlist file, permits only DNS names on port 443, caps completed request headers at 16 KiB, screens common IANA non-global/special-purpose addresses after DNS resolution, limits active clients, preserves tunnel half-closes, bounds blocked writes, and writes decision-only audit events to stdout. DNS resolution remains synchronous and does not have a hard deadline. It does not inspect TLS, parse ordinary HTTP requests, apply file controls, launch agents, or prevent direct network access around the proxy.

Example:

```sh
./build/shadow-mcp-proxy --allowlist examples/allowlist.txt --port 8765
HTTPS_PROXY=http://127.0.0.1:8765 HTTP_PROXY=http://127.0.0.1:8765 your-agent-command
```

The shell example is convenience wiring, not a bypass-resistant enforcement mode.

## Milestones

1. **MVP in this repository:** host policy, HTTPS CONNECT relay, SSRF-aware destination filtering, decision-only audit, unit tests.
2. **Sandbox launcher:** Landlock ABI probing, explicit filesystem grants, clean environment, inherited-FD hygiene, integration tests proving denied reads/writes.
3. **Non-bypassable egress:** cgroup placement and eBPF connect restriction or isolated network namespace with broker-only route; tests for direct IPv4/IPv6 sockets, DNS, child processes, and daemonization.
4. **Audit hardening:** journald/JSONL sink, rotation, bounded queues, event loss alarms, process identity, policy decision correlation.
5. **Compatibility and release:** kernel capability matrix, secure upgrades, signed policies/binaries, fuzzing, sanitizers, threat-model review, external security assessment.

## Acceptance criteria for enforcement claims

- A process launched by the sandbox cannot read a planted secret outside its allowed roots, including via symlinks and child processes.
- A process cannot write outside approved output roots.
- A process cannot reach any destination directly over IPv4 or IPv6 when the proxy is not used.
- The proxy denies disallowed hostnames and ports and screens tested loopback, link-local, private, documentation, benchmarking, and reserved destination ranges.
- Policy or kernel feature unavailability is surfaced and never silently downgrades enforcement.
- Audit logs identify allow/deny decisions without capturing content or credentials, and report any event loss.
- Current regression tests cover malformed requests, the exact and exceeded header-size boundary, numeric address spellings, IPv6 special-prefix boundaries, tunnel half-closes, write backpressure, and Linux descriptor-pressure recovery.
- Release-gate tests still need controlled DNS failures and answer filtering; policy-reload tests apply only if policy reload is implemented.
