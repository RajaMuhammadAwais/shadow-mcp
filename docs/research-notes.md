# Research notes

- MCP official security best practices, version dated 2025-11-25: https://modelcontextprotocol.io/docs/2025-11-25/tutorials/security/security_best_practices
  - Discusses confused-deputy risks, token passthrough, local MCP server compromise, consent, sandboxing, and reducing filesystem/network access.
- OWASP LLM06:2025 Excessive Agency: https://genai.owasp.org/llmrisk/llm062025-excessive-agency/
  - Excessive functionality, permissions, and autonomy are risk causes. Recommended controls include least privilege, complete mediation, approval for high-impact actions, and monitoring as impact reduction.
- Linux kernel BPF LSM documentation: https://docs.kernel.org/bpf/prog_lsm.html
  - BPF LSM supports privileged runtime instrumentation of LSM hooks for MAC and audit policies. It depends on kernel support and privileges.
- Linux kernel Landlock documentation: https://docs.kernel.org/userspace-api/landlock.html
  - Landlock lets a process, including an unprivileged process, restrict itself and future children. Filesystem and network rights vary by ABI. It is access control, not a complete visibility feed.
- Linux kernel libbpf program-type documentation: https://docs.kernel.org/bpf/libbpf/program_types.html
  - Lists cgroup socket-address BPF attachment points, including `cgroup/connect4` and `cgroup/connect6`, for IPv4 and IPv6 connect hooks.
- fanotify(7): https://man7.org/linux/man-pages/man7/fanotify.7.html
  - Provides notification and permission decisions, with kernel/filesystem constraints. The manual notes mmap-related blind spots and event queue overflow behavior.
- IANA IPv4 Special-Purpose Address Space registry, last updated 2026-12-08: https://www.iana.org/assignments/iana-ipv4-special-registry
  - Lists special-purpose prefixes and fields for destination validity, forwarding, and global reachability. The implementation blocks common non-global ranges and some conservative extra ranges.
- IANA IPv6 Special-Purpose Address Space registry, last updated 2025-10-09: https://www.iana.org/assignments/iana-ipv6-special-registry
  - Lists special-purpose prefixes and reachability attributes. The implementation accepts only the current global-unicast allocation range, with several non-global or reserved ranges denied conservatively.
- IANA IPv6 Address Space registry, last updated 2025-10-23: https://www.iana.org/assignments/ipv6-address-space
  - States that current IPv6 unicast allocations are limited to 2000::/3.
- Systematic Analysis of MCP Security (2025): https://arxiv.org/html/2508.12538v1
  - Experimental taxonomy includes direct and indirect tool injection. It discusses file-related attacks, trust in tool descriptions, shared context, and difficulty distinguishing data from instructions. These findings inform threat modeling, not kernel enforcement.
- MDN HTTP CONNECT: https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Methods/CONNECT
  - CONNECT creates a tunnel and relays data. A non-intercepting proxy can enforce destination authority policy, but does not inspect HTTPS application payloads.


- IPv6 prefix-boundary verification, retrieved 2026-12-12: the IANA registry lists `2001::/23` as not globally reachable except where a more-specific allocation overrides it, and `3fff::/20` as documentation space with destination, forwarding, and global reachability set to false. The classifier conservatively rejects the full `2001::/23`, including more-specific exceptions; the tests exercise both ends of that prefix and the `3fff::/20` boundary. IANA also marks `2001:20::/28` (ORCHIDv2) and `2001:30::/28` (Drone Remote ID) globally reachable, although the conservative parent-prefix rule still denies them. Source: https://www.iana.org/assignments/iana-ipv6-special-registry/iana-ipv6-special-registry.xhtml

## Landlock and seccomp implementation findings

- Linux kernel Landlock documentation: https://docs.kernel.org/userspace-api/landlock.html
  - Landlock access rights are explicit in the ruleset's handled-rights mask and vary by ABI. ABI 2 adds `LANDLOCK_ACCESS_FS_REFER`, while ABI 3 adds `LANDLOCK_ACCESS_FS_TRUNCATE`; the launcher requires ABI 3 and handles both where available.
  - For unprivileged enforcement, the process must set `no_new_privs` before `landlock_restrict_self()`. A successful restriction applies to the current thread and subsequently created children. Rules cannot be removed, only made more restrictive.
  - Filesystem objects opened before sandboxing are not subject to the new Landlock rules. The launcher therefore closes inherited file descriptors numbered 3 and above, but preserves standard streams. Those streams remain a deliberate boundary and must not carry sensitive pre-opened files.
  - The kernel documentation recommends granting hierarchy-leaf rights as narrowly as practical. This implementation enumerates regular files to provide explicit read grants and supports path/inode exclusions; allowed directories can still be listed.
- `seccomp(2)` Linux manual page: https://man7.org/linux/man-pages/man2/seccomp.2.html
  - Classic seccomp BPF receives the syscall number, architecture, instruction pointer, and raw argument values. It cannot dereference a pointer such as the sockaddr argument to `connect()`. The manual recommends validating the syscall architecture and notes ABI-specific syscall numbering concerns.
  - The launcher checks the native architecture and rejects the x32 syscall bit on x86-64. It supports native x86-64 and AArch64 builds.
- `io_uring_prep_socket(3)` Linux manual page: https://man7.org/linux/man-pages/man3/io_uring_prep_socket.3.html
  - `io_uring_prep_socket()` prepares an asynchronous socket creation request. The launcher denies `io_uring_setup`, `io_uring_enter`, and `io_uring_register`, in addition to the selected synchronous socket operations.
- Linux `include/linux/net.h`: https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git/tree/include/linux/net.h
  - The kernel defines `SOCK_TYPE_MASK` as `0xf`, separating base socket type values from flags such as `SOCK_CLOEXEC` and `SOCK_NONBLOCK`. The seccomp filter masks the type before testing `SOCK_RAW`.
- Implemented seccomp scope: deny `socket()` for `SOCK_RAW`, `AF_PACKET`, and `AF_UNIX`; deny `socketpair(AF_UNIX, ...)`; deny the listed io_uring syscalls. Ordinary TCP/UDP socket creation and `connect()` remain allowed. The launcher does not enable Landlock's TCP-connect rights and does not enforce destination-level egress policy.
- Validation on the current AArch64 Linux sandbox (kernel 6.18.38+, Landlock ABI 7): `shadow-mcp-run --check` reports Landlock and seccomp support. The full CMake build and six CTest cases pass, including the sandbox integration test. This is local test evidence, not an external security audit.

- `ld.so(8)` manual page: https://man7.org/linux/man-pages/man8/ld.so.8.html
  - The dynamic loader can consult `/etc/ld.so.cache` when resolving shared objects. The sandbox must grant any loader inputs required by the target runtime explicitly.
- `ldd(1)` manual page: https://man7.org/linux/man-pages/man1/ldd.1.html
  - The manual warns against using `ldd` on untrusted executables because some implementations may execute code to obtain dependency information. Static inspection such as `objdump -p` or `readelf -d` is safer for direct ELF dependency metadata, but transitive dependency resolution still needs to be done explicitly.
