# Shadow-MCP / Agent Firewall architecture

A Linux-first layered design is the right starting point. **A local proxy alone is not a firewall**: an agent can ignore `HTTP_PROXY` and open a direct socket. This repository contains a C++ HTTPS `CONNECT` broker, a default-deny host policy, an optional Linux Landlock/seccomp launcher, and an opt-in cgroup v2/eBPF wrapper for `connect()`-based egress restriction. The cgroup wrapper is not a complete firewall and has explicit kernel/host assumptions.

The intended project target is Windows, macOS, and Linux. The Linux default build and CTest suite have passed; privileged cgroup/eBPF runtime behavior remains host-dependent and is not established by compilation. The explicit proxy plus six CTest tests also passed on GitHub Actions `macos-15` (CI run 49142398885), which does not validate macOS system enforcement or packaging. On `windows-2025`, CI builds the shared policy core and passes `policy_tests` and `address_policy_tests` (CI run 49145585996). That job does not build the proxy, tunnel, or audit sink, and it does not validate Windows enforcement or packaging. The proxy depends on POSIX networking and file-descriptor APIs, so it is not yet a portable Windows core. Keep build/test, enforcement, package, and security claims separate.

## Research findings that shape the design

- The official MCP security guidance treats local MCP servers as potentially risky code. It recommends showing the command, obtaining explicit consent, sandboxing local servers, and minimizing their filesystem and network access. [1]
- OWASP's Excessive Agency guidance recommends limiting functionality and permissions, enforcing complete mediation at downstream systems, and requiring user approval for high-impact actions. Logs and rate limits can limit damage, but they do not replace access control. [2]
- A 2025 MCP security study tested tool and file injection patterns, including agent over-reliance on tool descriptions. The firewall must therefore take authority from explicit user or host grants, not from a tool's own description. [3]
- Linux Landlock lets an unprivileged process restrict itself. Its rules apply to the current thread and future children, and supported rights depend on the kernel ABI. The launcher must probe capabilities and must not silently skip requested enforcement. [4]
- Seccomp classic-BPF filters inspect the syscall number, architecture, and argument values. They do not dereference pointer arguments, so a filter cannot use a `connect()` sockaddr pointer for destination policy. Architecture validation is required. [11]
- `io_uring` can submit socket-creation requests. The launcher therefore denies `io_uring_setup`, `io_uring_enter`, and `io_uring_register` in addition to filtering relevant `socket()` and `socketpair()` requests. [12]
- Linux defines `SOCK_TYPE_MASK` as `0xf`; the seccomp filter masks socket type flags before comparing against `SOCK_RAW`. [13]
- BPF LSM programs let privileged users attach mandatory access-control or audit policies to Linux security hooks. This is not a zero-configuration, cross-platform primitive. [5]
- Linux cgroup socket-address BPF programs provide `connect4` and `connect6` attachment points. These are candidates for blocking direct sockets from the agent's cgroup. [8]
- fanotify can make file permission decisions, but it has limitations such as missing some mmap-related activity and dropping events when its queue overflows. It should be treated as optional monitoring, not complete file telemetry. [6]
- HTTP `CONNECT` establishes a TCP tunnel and relays bytes in both directions. Without TLS interception, the proxy can make decisions about the requested hostname and port, but cannot inspect HTTPS application content. [7]

## Cross-platform design direction

Share policy parsing, hostname matching, audit schemas, and protocol-independent tests where practical. Keep the enforcement API behind OS-specific adapters; do not pretend that Landlock, seccomp, cgroup BPF, environment variables, WFP, and Network Extension provide interchangeable coverage.

On Windows, research WFP ALE authorization-connect and connect-redirect layers. Microsoft notes that a WFP user-mode application may avoid a callout driver; a driver requires a separate driver-development, test/debug, HLK, package, and signing/distribution effort. Begin with user-mode feasibility and an explicit proxy mode; defer a kernel callout until its necessity and lifecycle are demonstrated. [17] [18] [19] On macOS, `NETransparentProxyProvider` is available starting in macOS 11 and depends on Network Extension entitlements and distribution setup. Its API documents that returning `false` for a new flow permits direct communication, so rejection must use correct fail-closed semantics. System extensions require signing and either Mac App Store distribution or notarization. [20] [21] [22] [23] These are platform constraints, not yet Shadow-MCP implementations.

Keep Linux Landlock and cgroup/eBPF as optional Linux adapters. Landlock network rights are ABI- and port-scoped, while cgroup connect hooks do not cover every network path; neither is a cross-platform firewall abstraction. [24] [25] [26] The explicit-proxy build/test path is verified on Linux and macOS; Windows CI currently covers only the shared policy core. Next, extend Windows build/test coverage to the proxy, tunnel, and audit components after porting their platform-specific APIs, then implement and test native adapters independently. A GitHub Actions OS matrix can validate builds and portable behavior, but it cannot substitute for privileged Linux attach tests, Windows driver validation/signing, or macOS entitlement and notarization tests. [27] Per-OS packages should follow verified build/install rules and runtime-dependency handling rather than be declared supported merely because CPack can generate packages. [28] Primary documentation is collected in [research notes](docs/research-notes.md).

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
           +--> Audit sink: bounded queue, JSONL stdout/private file, content redaction

Agent/MCP child -- broker-only route --> C++ local egress broker
                                              |
                                              +--> hostname/port allowlist
                                              +--> DNS resolution and address filtering
                                              +--> upstream TLS tunnel
```

### Filesystem access

The current `shadow-mcp-run` launcher requires Landlock ABI 3 or newer. It builds read-only rules for individual regular files beneath `--allow-read` roots and permits directory listing. `--deny-read` excludes an existing path and matching inode, including hard-link aliases. It must be under an allowed root. Paths outside all read roots, symlinks, and special files are not granted. Excluded names may remain visible through parent-directory listing. `.env` files inside a granted root should be excluded explicitly; SSH keys outside all allowed roots are denied by default. Do not add an entire home directory as a shortcut to runtime grants.

`--allow-exec` grants read and execute rights to an exact regular file. The command remains an explicit grant. On Linux, `--auto-deps` can statically inspect supported ELF `PT_INTERP` and recursive `DT_NEEDED` metadata with trusted `readelf`; it adds the interpreter as an executable grant and resolved libraries as read grants, plus `/etc/ld.so.cache` when present. Missing or unresolved dependencies stop the launch. Project inputs still require explicit `--allow-read` roots, and writable output roots are not implemented. The launcher constructs an empty environment, closes inherited descriptors numbered 3 and above, and preserves stdin/stdout/stderr. Landlock does not restrict filesystem objects opened before sandboxing, and seccomp does not revoke an already-open socket descriptor. Standard streams can therefore carry access beyond path and socket-creation rules; they remain an explicit trust boundary. [4] [11]

The launcher applies Landlock and seccomp before `execve`. Unsupported required facilities cause it to stop rather than run unsandboxed. It requires ABI 3 to handle truncate and cross-directory link/rename rights. The current ruleset handles filesystem permissions only; the launcher does not use Landlock's network rights. [4]

Evaluate fanotify as an additional audit or permission hook, not as the primary sandbox. The product must expose kernel configuration, filesystem behavior, event queue limits, and mmap blind spots. An event overflow should produce an explicit “monitoring incomplete” state. [6]

### Network access

The C++ broker binds to loopback, accepts only `CONNECT`, requires an explicit hostname allowlist, denies ports other than 443 by default, resolves the target as an absolute DNS name (not a search-list-relative name), rejects numeric address spellings and common non-global/special-purpose destination ranges, and avoids logging payloads. It connects to a screened resolved socket address rather than resolving the hostname a second time. Address-candidate connects share a deadline, but the system `getaddrinfo()` call is synchronous and is not bounded by that deadline. HTTPS content remains encrypted inside an ordinary CONNECT tunnel. [7] [9] [10]

The seccomp filter denies `socket()` for `SOCK_RAW`, `AF_PACKET`, and `AF_UNIX`; it also denies `socketpair(AF_UNIX, ...)` and the three io_uring syscalls listed above. By itself it allows ordinary TCP and UDP socket creation and does not block `connect()` or `bind()`; seccomp cannot dereference the sockaddr pointer supplied to `connect()`. The optional `shadow-mcp-sandbox` wrapper attaches cgroup `connect4` and `connect6` programs before releasing the child. The IPv4 program permits only TCP to `127.0.0.1:<configured-port>`; other IPv4 destinations and all IPv6 `connect()` attempts are denied. The proxy remains responsible for hostname authorization. [8]

The wrapper attaches with cgroup BPF flags `NONE`, which disallows further programs in its subtree, then queries the effective program chain for each hook and proceeds only if the sole effective program is its own. This avoids `ALLOW_MULTI` parent-after-child policy composition overriding the filter's verdict; an effective ancestor program or a kernel that cannot perform the effective query causes a fail-closed refusal. The launcher requires a cgroup v2 mount exposing its visible hierarchy root, then checks whether the target identity can write `cgroup.procs` in any visible cgroup ancestor, because cgroup v2 migration requires write access to both the destination and the common ancestor of source/destination. [14] [15] [16]

These hooks mediate `connect()` attempts, not every network path. Unconnected UDP `sendto()` is outside their scope, and inherited/pre-connected sockets—including standard streams—can carry traffic without a new connect hook. The wrapper requires cgroup v2, writable delegation, `cgroup.kill`, BPF privileges, and a trusted host administrator. Root or another privileged host operator can change ancestor policies after the check. Where these bypasses or host-trust assumptions are unacceptable, use a network namespace or an independently managed host firewall. The privileged smoke test is the only test of real kernel attach/traffic behavior; it requires an appropriately configured cgroup and has not run on hosts without those privileges.

Do not enable TLS interception by default. It changes local certificate trust, can conflict with certificate pinning, and changes the agent's trust assumptions. Implement hostname controls and kernel bypass prevention first. Treat payload inspection as a separate opt-in decision.

## Code design and policy behavior

The MVP separates policy matching, HTTP request parsing, connection handling, and audit output. `HostPolicy` normalizes and matches hostnames. Exact rules and `*.suffix` rules are supported; a wildcard does not include the suffix apex. The policy defaults to deny. CONNECT requests to ports other than 443 are denied. Common non-global and special-purpose resolved IP ranges are not relayed. The deny policy conservatively blocks some IPv6 ranges that contain globally reachable special-purpose exceptions.

Proxy audit records are JSONL with a UTC timestamp, event and interaction IDs, process and process-instance IDs, action, result, normalized host, port, reason, and the exact matched allowlist rule when one exists. The logger excludes request headers, payloads, credentials, client addresses, file contents, and environment values. The default sink is stdout; `--audit-file` selects an absolute local file path with 0600 file and lock permissions, a bounded queue, size-based rotation, and an exclusive advisory lock for cooperating instances. The sink rejects symlink and hard-link targets and group/world-writable parent directories. Before retention, backup entries are checked as owned singly linked regular files and tightened to mode 0600. Queue overflow emits an `audit_event_loss` JSONL record; write, flush, or rotation failure is reported to stderr and makes the final flush fail. Failed rotation disables the sink rather than permitting unbounded append growth. [2]

The local file sink defaults to 10 MiB per file and three backups. It calls `fsync()` during flush, including graceful SIGINT/SIGTERM shutdown, rather than after each event. Synchronous DNS resolution can delay worker shutdown and the final flush. Rotation is size-bounded for accepted records but is not tamper-proof; an individual record larger than the configured file bound fails the sink. Advisory locking cannot constrain unrelated writers. Stdout can be collected by journald, but Shadow-MCP does not call the journald API or detect journal-side rate limiting and retention drops. Logging failure does not alter the network policy decision; it can leave the audit trail incomplete. The policy and kernel layers remain responsible for enforcement. [2]

## Current implementation

- C++17 loopback-only HTTPS `CONNECT` proxy.
- Explicit exact and wildcard hostname allowlist with default-deny behavior.
- TCP port 443 restriction; strict and legacy numeric IP spellings, localhost, and mDNS names are rejected.
- Common non-global and special-purpose destinations are screened after DNS resolution.
- Bidirectional tunnel preserves TCP half-closes and bounds writes to non-reading peers.
- Completed request headers are capped; structured JSONL audit output and a concurrent connection limit are applied.
- Tests cover hostname/address policy, matched-rule identity, tunnel shutdown/backpressure, audit queue loss, safe file paths and permissions, rotation, proxy request/header denials, and Linux descriptor-pressure recovery.
- Linux `shadow-mcp-run` launcher with read-only Landlock policy (ABI 3+), exact executable grants, explicit read roots/exclusions, empty environment, nonstandard-FD closure, and the limited seccomp rules described above.
- Sandbox integration test covers readable allowed file, `.env` and SSH-key exclusions, hard-link alias denial, symlink/outside-root denial, path-write denial, socket policy, clean environment, and inherited-FD closure.
- Optional `shadow-mcp-sandbox` cgroup v2/eBPF wrapper restricts IPv4/IPv6 `connect()` to the configured IPv4 loopback TCP proxy endpoint, verifies the effective BPF chain, checks every cgroup ancestor for target-identity migration access, drops root to a specified non-root account, and supervises descendants with `cgroup.kill`.
- A privileged cgroup smoke test checks the allowed proxy endpoint, denied off-endpoint IPv4 and IPv6 connects, and absence of inherited environment secrets. It is skipped unless host cgroup/BPF prerequisites are explicitly supplied.

Not implemented: automatic agent/proxy integration, writable output grants, runtime dependency discovery, coverage for unconnected UDP `sendto()` or pre-connected/inherited sockets, a network-namespace fallback, fanotify monitoring, TLS decryption, policy reload, GUI, or persistent service. Setting proxy environment variables is convenience wiring, not enforcement.

## Implementation roadmap

1. **Current MVP:** proxy policy, TLS tunnel, audit, and tests.
2. **Read-only Landlock/seccomp launcher (implemented):** explicit read/exclusion/executable grants, runtime ABI detection, empty environment, nonstandard-FD closure, socket/io_uring syscall filters, and sandbox integration tests.
3. **Connect-hook egress guard (implemented, opt-in):** cgroup v2 placement and eBPF restriction of `connect()` to the broker endpoint, with effective-chain and migration checks. A complete network boundary still needs evaluation of unconnected UDP, inherited sockets, and a possible network-namespace route.
4. **Audit hardening (implemented):** structured JSONL, a stdout default and private local-file sink, bounded queue and explicit loss reporting, rotation, and process/interaction/policy correlation. Direct journald integration is not implemented.
5. **Release readiness:** kernel compatibility matrix, malformed-request fuzzing, sanitizers, dependency/security review, threat-model review, and external assessment.

## Acceptance tests before claiming enforcement

- The smoke test verifies an allowed file can be read while planted `.env` and SSH-key paths, hard-link aliases, symlinks, and paths outside all grants are denied.
- The smoke test verifies path-based file writes and file creation are denied. Standard streams remain inherited and are not covered by path-based isolation.
- Symlink, rename, and child-process attempts cannot bypass denied reads or writes. This broader adversarial criterion needs additional coverage beyond the current smoke test.
- With the cgroup wrapper active, the privileged smoke test permits only TCP to the configured proxy IPv4 endpoint and denies tested off-endpoint IPv4 and IPv6 `connect()` calls; it does not test unconnected UDP `sendto()` or inherited connected sockets.
- The broker denies disallowed hosts and ports, plus loopback, link-local, private, reserved, and metadata-service destinations.
- Unsupported kernel features produce an explicit error instead of an unrestricted fallback.
- Audit records decisions without content or secrets and makes event loss visible.
- Audit smoke tests verify one-event-per-line JSON, action/result and policy correlation, stdout compatibility, file mode 0600, bounded rotation, queue-overflow notices, and rejection of symlink/hard-link targets. Journald-side retention and rate-limit behavior remains host-configured and is not detectable by the application.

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
[11]: https://man7.org/linux/man-pages/man2/seccomp.2.html "seccomp(2) Linux Manual Page"
[12]: https://man7.org/linux/man-pages/man3/io_uring_prep_socket.3.html "io_uring_prep_socket(3) Linux Manual Page"
[13]: https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git/tree/include/linux/net.h "Linux include/linux/net.h"
[14]: https://docs.kernel.org/admin-guide/cgroup-v2.html "Linux Kernel cgroup v2 documentation"
[15]: https://raw.githubusercontent.com/torvalds/linux/master/include/uapi/linux/bpf.h "Linux BPF UAPI attach flags and effective-query semantics"
[16]: https://man7.org/linux/man-pages/man5/proc_pid_mountinfo.5.html "proc_pid_mountinfo(5) Linux manual page"
[17]: https://learn.microsoft.com/en-us/windows/win32/fwp/about-windows-filtering-platform "Windows Filtering Platform overview"
[18]: https://learn.microsoft.com/en-us/windows/win32/fwp/ale-layers "Windows ALE layers"
[19]: https://learn.microsoft.com/en-us/windows-hardware/drivers/network/roadmap-for-developing-wfp-callout-drivers "WFP callout driver development roadmap"
[20]: https://developer.apple.com/documentation/networkextension/netransparentproxyprovider "Apple NETransparentProxyProvider"
[21]: https://developer.apple.com/documentation/bundleresources/entitlements/com.apple.developer.networking.networkextension "Apple Network Extensions entitlement"
[22]: https://developer.apple.com/documentation/systemextensions "Apple System Extensions"
[23]: https://developer.apple.com/documentation/security/notarizing_macos_software_before_distribution "Apple macOS notarization guidance"
[24]: https://docs.kernel.org/bpf/libbpf/program_types.html "Linux BPF program types and cgroup connect hooks"
[25]: https://docs.kernel.org/userspace-api/landlock.html "Linux Landlock userspace API"
[26]: https://www.netfilter.org/projects/nftables/manpage.html "nftables manual"
[27]: https://docs.github.com/en/actions/using-jobs/using-a-matrix-for-your-jobs "GitHub Actions matrix strategy"
[28]: https://cmake.org/cmake/help/latest/module/CPack.html "CMake CPack module"
