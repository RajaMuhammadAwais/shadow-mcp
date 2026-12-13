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
- Linux kernel cgroup v2 documentation: https://docs.kernel.org/admin-guide/cgroup-v2.html
  - `cgroup.procs` migrates processes subject to write access at the destination and the common ancestor of source and destination; `cgroup.kill` kills the cgroup and descendants and handles concurrent forks/migrations. The launcher checks the target identity's access to every visible cgroup ancestor's `cgroup.procs` and requires `cgroup.kill` for supervised cleanup.
- Linux `proc_pid_mountinfo(5)`: https://man7.org/linux/man-pages/man5/proc_pid_mountinfo.5.html
  - The launcher verifies the most-specific cgroup2 mount covering `--cgroup-root` exposes `/` as its mount root before walking ancestors; a subtree-only/bind-mounted view is rejected so the migration check does not silently stop before the visible hierarchy root. This local mountinfo observation is a defensive implementation precondition, not a claim about hidden host mounts.
- Linux kernel BPF UAPI: https://raw.githubusercontent.com/torvalds/linux/master/include/uapi/linux/bpf.h
  - `BPF_PROG_TYPE_CGROUP_SOCK_ADDR` programs are attached to a cgroup v2 fd with connect attach types; the `bpf_sock_addr` destination fields are the hook input. The kernel selftest `connect_force_port4.c` compares `ctx->user_port` with `bpf_htons(port)` and `ctx->user_ip4` with `bpf_htonl(address)`, which is the byte-order convention used in the filter.
- Linux kernel BPF UAPI cgroup attach flags: https://raw.githubusercontent.com/torvalds/linux/master/include/uapi/linux/bpf.h
  - `BPF_F_ALLOW_MULTI` executes child programs before parent programs, runs eligible programs regardless of earlier return values, and allows parent programs to override prior decisions. Attach flag `NONE` disallows additional BPF programs in the attached cgroup's subtree. The wrapper therefore uses `NONE` and rejects an effective chain containing anything beyond its own policy.
- Linux kernel BPF syscall documentation: https://docs.kernel.org/userspace-api/ebpf/syscall.html
  - `BPF_PROG_QUERY` with `BPF_F_QUERY_EFFECTIVE` reports the BPF programs currently effective at a cgroup, including inherited programs from ancestors. The wrapper requires this query to succeed and to return exactly its own program for each connect hook; unsupported queries fail closed.
- Linux kernel BPF cgroup connect selftest: https://raw.githubusercontent.com/torvalds/linux/master/tools/testing/selftests/bpf/progs/connect_force_port4.c
  - Uses `SEC("cgroup/connect4")`, network-byte-order address/port comparisons, and returns 1 for an allowed connect. This is a kernel selftest example, not a guarantee that every distribution enables BPF or grants attachment privileges.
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
- Prior validation on the current AArch64 Linux sandbox (kernel 6.18.38+, Landlock ABI 7): `shadow-mcp-run --check` reports Landlock and seccomp support; the default build and sandbox integration test passed. Cgroup BPF integration cannot run in this sandbox because the cgroup filesystem is not writable and the process lacks the required capabilities. This is local test evidence, not an external security audit.

- `ld.so(8)` manual page: https://man7.org/linux/man-pages/man8/ld.so.8.html
  - The dynamic loader can consult `/etc/ld.so.cache` when resolving shared objects. The sandbox must grant any loader inputs required by the target runtime explicitly.
- `ldd(1)` manual page: https://man7.org/linux/man-pages/man1/ldd.1.html
  - The manual warns against using `ldd` on untrusted executables because some implementations may execute code to obtain dependency information. Static inspection such as `objdump -p` or `readelf -d` is safer for direct ELF dependency metadata, but transitive dependency resolution still needs to be done explicitly.

## Audit logging hardening findings (retrieved 2026-12-13)

- OWASP Logging Cheat Sheet: https://cheatsheetseries.owasp.org/cheatsheets/Logging_Cheat_Sheet.html
  - Security events should carry enough context for monitoring and investigation, including event time, event type, action, result, reason, and an interaction identifier that links events from one request.
  - Do not directly log access tokens, passwords, encryption keys, or other primary secrets. Test logging for injection, unwanted side effects, resource exhaustion, missing permissions, and disk-full behavior.
- Linux `open(2)`: https://man7.org/linux/man-pages/man2/open.2.html
  - `O_APPEND` positions each write at end-of-file atomically on local filesystems, `O_CLOEXEC` avoids descriptor leakage races, and `O_NOFOLLOW` rejects a symbolic link in the final path component. `O_CREAT` mode is modified by umask, so the application should verify or tighten the resulting file mode.
- Linux `write(2)`: https://man7.org/linux/man-pages/man2/write.2.html
  - A write may be partial or interrupted after transferring bytes. Writers must retry the remaining bytes and surface errors. A successful write alone does not guarantee durable storage; `fsync()` is needed when durability is required.
- systemd `journald.conf`: https://www.freedesktop.org/software/systemd/man/journald.conf.html
  - Journald provides configurable message rate limiting with a generated dropped-message notice, and bounds storage with size, file-count, and rotation limits. Therefore stdout JSONL collected by systemd can use the system journal's configured retention, but the application must not assume journald is present or that no rate-limit drops occur.
- `systemd.journal-fields(7)`: https://manpages.debian.org/testing/systemd/systemd.journal-fields.7.en.html
  - The journal attaches trusted process metadata such as `_PID`, `_UID`, `_GID`, `_EXE`, and cgroup fields. User-supplied structured field names without a leading underscore are not independently validated by journald.
- `flock(2)`: https://man7.org/linux/man-pages/man2/flock.2.html
  - Locks are advisory and apply to an open file description. A local JSONL sink can use an exclusive lock to prevent multiple cooperating Shadow-MCP instances from rotating/writing the same configured file concurrently; this does not protect against writers that ignore the lock.
