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
