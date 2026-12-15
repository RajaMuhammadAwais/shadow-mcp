# Shadow-MCP / Agent Firewall: design

## Decision

Build a Linux-first, local agent sandbox with distinct enforcement planes. A launcher applies kernel filesystem restrictions and a limited seccomp syscall filter; a separate network broker evaluates hostnames and outbound destinations; an optional cgroup v2/eBPF wrapper restricts `connect()` attempts to the broker endpoint. These components are not yet a complete host firewall.

A localhost HTTP proxy by itself is not a security boundary. An agent process can ignore `HTTP_PROXY` and create sockets directly. The proxy cannot report or stop direct socket attempts. The cgroup wrapper and proxy are separate commands and do not automatically integrate, but the wrapper limits IPv4/IPv6 `connect()` destinations to the configured IPv4 loopback TCP proxy endpoint. Do not claim comprehensive network isolation: unconnected UDP `sendto()` and inherited/pre-connected sockets remain outside these hooks.

## Cross-platform target and current support

The product goal is Windows, macOS, and Linux. The Linux default build and CTest suite have passed; live privileged cgroup/eBPF enforcement remains dependent on host delegation and is not inferred from compilation. The explicit proxy and six CTest tests have also passed in GitHub Actions on macOS 15 (CI run 49142398885); this does not establish macOS system enforcement or package support. On `windows-2025`, CI builds the shared policy core and passes `policy_tests` and `address_policy_tests` (CI run 49145585996). It does not build the proxy, tunnel, or audit sink, and it does not validate Windows enforcement or packages. The proxy and tunnel use POSIX APIs, while the launcher and its Landlock/seccomp/cgroup/eBPF controls are Linux-specific. Keep the current scope boundary explicit rather than calling the existing binary cross-platform.

Keep policy, configuration, and audit behavior shared where the APIs permit, but model network enforcement as OS-specific adapters. Stage delivery as (1) extend Windows build/test coverage from the shared policy core to the proxy, tunnel, and audit components after porting their platform-specific APIs; (2) validate opt-in enforcement adapters against each OS's permissions and bypass paths; (3) add install/uninstall and per-OS packaging only after runtime dependencies and signing requirements are tested. On Windows, evaluate WFP user-mode APIs before accepting the engineering and distribution cost of a callout driver. On macOS, design around Network Extension entitlements and transparent-proxy flow semantics; rejection must not fall back to direct communication. Linux controls remain separate Linux-only mechanisms. The primary source review and implementation constraints are in [`docs/research-notes.md`](docs/research-notes.md).

## Threat model

Protect developer secrets and selected project files from an untrusted or compromised local MCP server or agent subprocess. Threats include a tool reading files outside its task scope, a malicious tool sending data to an unapproved domain, DNS rebinding or SSRF through the proxy, and accidental over-broad access. Assume the kernel and launcher are trusted. A same-user attacker that can ptrace or alter the launcher, a compromised kernel, root, or a process with equivalent privileges is outside the prototype's protection boundary.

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

The current `shadow-mcp-run` launcher constructs an empty environment and closes inherited descriptors numbered 3 and above. It preserves stdin, stdout, and stderr as explicit channels. Data or access already carried through those streams is outside the path policy. Landlock does not apply filesystem restrictions to objects opened before enforcement, and seccomp does not revoke an already-open socket descriptor. Callers must not attach sensitive files or unauthorized sockets to standard streams.

The launcher applies Landlock before `execve`, so the restrictions continue into the launched command and its descendants. It requires Landlock ABI 3 or newer. The policy grants directory listing and read access to individual regular files under each `--allow-read` root. `--deny-read` excludes a selected path and matching inode, including hard-link aliases. It must refer to an existing path inside an `--allow-read` root. Paths outside all read roots are denied. Symlinks and special files receive no read grant. Directory listing remains allowed, so excluded filenames under readable parents may still be visible.

`--allow-exec` grants read and execute access to an exact regular file. The command executable remains an explicit grant. For supported Linux ELF commands, `--auto-deps` statically inspects `PT_INTERP` and recursive `DT_NEEDED` metadata with trusted `readelf`, grants the interpreter execute access, and adds resolved shared libraries as read grants; missing or unresolved dependencies stop launch. Project inputs still require explicit `--allow-read` grants, and common system directories are not implicitly granted. Filesystem writes are denied; writable output roots are not implemented. The launcher checks required kernel support and fails rather than launching without Landlock or seccomp. The current ruleset handles filesystem rights only; it does not enable Landlock's network rights. Landlock is access control, not a complete read-telemetry feed.

The launcher is a low-level primitive, not a complete agent manager. It does not resolve or validate MCP policy, automatically configure the proxy, add writable output grants, preserve selected environment values, or provide the proxy's audit logger. Standard streams remain inherited. These behaviors must be treated as explicit trust and usability boundaries.

Use fanotify only as an optional event/permission monitor for cases that need file-level decision or audit data. It depends on kernel configuration and has blind spots, including mmap-related activity and filesystem-specific behavior. Queue overflow must be surfaced as loss of visibility, never reported as a clean audit stream. Landlock remains the primary unprivileged file boundary.

### Network boundary

The current seccomp filter denies `socket()` requests for `SOCK_RAW`, `AF_PACKET`, and `AF_UNIX`. It also denies `socketpair(AF_UNIX, ...)` and the `io_uring_setup`, `io_uring_enter`, and `io_uring_register` syscalls. Ordinary TCP and UDP socket creation remains allowed. The filter does not block `connect()` or `bind()`. Seccomp filters receive syscall argument values; they cannot dereference the pointer to a `connect()` destination address. The separate optional cgroup wrapper attaches `connect4`/`connect6` programs before exec: only TCP to `127.0.0.1:<proxy-port>` is allowed; all other IPv4 and every IPv6 `connect()` attempt are denied. The wrapper requires cgroup v2, BPF attach/query support, `cgroup.kill`, and a writable cgroup parent.

The egress broker binds to loopback and accepts CONNECT for TCP port 443. The current prototype requires an explicit hostname allowlist, rejects strict and legacy numeric IP spellings and local names, resolves the hostname as an absolute DNS name, screens common non-global and special-purpose destination ranges, connects to the vetted resolved sockaddr, and relays bytes without decrypting TLS. The address filter uses a conservative subset of IANA registry semantics; it is not a complete routability oracle. DNS uses synchronous `getaddrinfo()` and can exceed the TCP connect-attempt deadline.

The cgroup wrapper attaches with BPF flags `NONE` to disallow new descendant programs and queries the effective BPF chain for each hook; it fails closed unless its own program is the sole effective program. This matters because `ALLOW_MULTI` chains execute child programs before parent programs and permit parent verdicts to override earlier decisions. The wrapper requires a cgroup v2 mount exposing its visible hierarchy root and checks that the target identity cannot write `cgroup.procs` in any visible ancestor; cgroup v2 migration requires destination and common-ancestor write permissions. The implementation drops a root-launched child to a specified non-root account and supervises descendants with `cgroup.kill`. The proxy remains the layer that understands hostnames; proxy environment variables are convenience only. Host administrators are trusted and can change ancestor policy after the check.

Connect hooks do not mediate unconnected UDP `sendto()` or traffic through pre-connected/inherited standard descriptors. These limits need a network namespace or separately managed host firewall when comprehensive egress restriction is required. Privileged kernel attach/traffic testing requires a configured delegated cgroup and BPF privileges; ordinary CI cannot claim it has exercised those kernel paths.

Do not install a TLS interception certificate by default. A normal CONNECT proxy sees the requested host/port and forwards an opaque encrypted stream. TLS interception changes the trust model, can break certificate pinning, and requires a separate explicit product decision.

### Policy and audit

Policy is default-deny and declarative. Host patterns use exact DNS names or `*.suffix`, where the wildcard excludes the suffix apex. File permissions use explicit roots and rights rather than string matching on path prefixes. Resolve paths to kernel objects and use Landlock rules to reduce symlink and rename risks.

Proxy audit records are JSONL with time, event ID, interaction ID, process ID and process-instance ID, action, result, normalized hostname, port, reason, and the exact matched hostname rule when one exists. They exclude request headers, payloads, credentials, client addresses, file contents, and environment values. A bounded 1024-record queue emits a loss notice when it overflows. Queue, write, flush, or rotation failures are reported; they do not change the proxy policy decision, but can make its audit trail incomplete. A rotation failure disables that sink rather than allowing unbounded file growth.

Stdout remains the default sink. `--audit-file` selects an absolute path in a directory owned by the effective user or root and not writable by group or others. The file sink rejects symlink and hard-link targets, sets the log and `.lock` sidecar to 0600, and holds an exclusive advisory lock for cooperating instances. It validates and tightens existing backups before retaining them. It appends JSONL and rotates at 10 MiB, keeping three backups by default. `fsync()` runs at flush, including graceful SIGINT/SIGTERM shutdown, not after every record. Synchronous DNS resolution can delay worker shutdown and therefore the final flush. Stdout can be collected by systemd journald, but journal retention and rate limiting are configured outside the application. Shadow-MCP does not detect journal-side drops or provide a direct journald API sink.

## Current proxy behavior

`shadow-mcp-proxy` implements a small HTTP/1.x CONNECT proxy. It binds to `127.0.0.1`, requires an allowlist file, permits only DNS names on port 443, caps completed request headers at 16 KiB, screens common IANA non-global/special-purpose addresses after DNS resolution, limits active clients, preserves tunnel half-closes, bounds blocked writes, and writes structured decision-only JSONL to stdout or an optional protected rotating file. DNS resolution remains synchronous and does not have a hard deadline. It does not inspect TLS, parse ordinary HTTP requests, launch agents, or prevent direct network access around the proxy.

```sh
./build/shadow-mcp-proxy --allowlist examples/allowlist.txt --port 8765
HTTPS_PROXY=http://127.0.0.1:8765 HTTP_PROXY=http://127.0.0.1:8765 your-agent-command
```

The shell example is convenience wiring, not a bypass-resistant enforcement mode.

## Milestones

1. **MVP in this repository:** host policy, HTTPS CONNECT relay, SSRF-aware destination filtering, decision-only audit, and unit tests.
2. **Read-only sandbox baseline (implemented):** Landlock ABI probing, explicit read/exclusion/executable grants, empty environment, inherited-FD hygiene, seccomp socket and io_uring filters, and integration tests for denied reads and path writes.
3. **Connect-hook egress restriction (implemented, opt-in):** cgroup v2 placement and eBPF connect restriction to the broker endpoint, with effective-chain and migration checks. Full egress isolation still requires handling unconnected UDP and inherited sockets, potentially using a network namespace.
4. **Audit hardening (implemented):** structured JSONL, stdout and private local-file sinks, rotation, bounded queue and loss reporting, and process/interaction/policy correlation. Direct journald integration is not implemented.
5. **Compatibility and release:** kernel capability matrix, secure upgrades, signed policies/binaries, fuzzing, sanitizers, threat-model review, and external security assessment.

## Acceptance criteria for enforcement claims

- The sandbox smoke test verifies that an allowed regular file is readable, while explicit `.env` and SSH-key paths, a hard-link alias, a symlink, and a file outside every read root are denied.
- The sandbox smoke test verifies denial of path-based file writes and file creation. Writable output roots are not implemented.
- Standard streams remain inherited and can carry data or access to pre-opened objects. They are not covered by the path policy.
- With the cgroup wrapper active, the privileged smoke test verifies that the configured proxy endpoint is allowed and representative other IPv4 and IPv6 `connect()` attempts are denied. It does not exercise unconnected UDP or inherited sockets and requires host privileges/delegation.
- The proxy denies disallowed hostnames and ports and screens tested loopback, link-local, private, documentation, benchmarking, and reserved destination ranges.
- Unsupported kernel features produce an explicit error instead of an unrestricted fallback.
- Audit logs identify allow/deny decisions without capturing content or credentials, and report any event loss.
- Audit tests validate JSONL serialization and correlation, queue-overflow notices, file permissions, rotation, symlink/hard-link rejection, stdout compatibility, and graceful flush. Journal-side rate-limit or retention drops remain outside application visibility.
- Current regression tests cover malformed requests, the exact and exceeded header-size boundary, numeric address spellings, IPv6 special-prefix boundaries, tunnel half-closes, write backpressure, and Linux descriptor-pressure recovery.
- Sandbox tests cover denied raw, packet, and Unix socket creation, denied Unix socketpairs, allowed TCP socket creation, clean environment, and inherited nonstandard-FD closure. Direct-connect policy remains future work.
- Release-gate tests still need controlled DNS failures and answer filtering; policy-reload tests apply only if policy reload is implemented.
