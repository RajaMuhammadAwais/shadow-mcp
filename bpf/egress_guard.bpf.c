// SPDX-License-Identifier: GPL-2.0
#include <linux/bpf.h>
#include <linux/in.h>

#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>

/* Linux socket values; avoid libc headers in the BPF compilation target. */
enum {
    SHADOW_AF_INET = 2,
    SHADOW_SOCK_STREAM = 1,
};

struct proxy_endpoint {
    __u32 ipv4; /* Network byte order. */
    __u16 port; /* Host byte order; converted before comparison. */
    __u16 reserved;
};

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct proxy_endpoint);
} proxy_endpoint_map SEC(".maps");

static __always_inline int is_allowed_proxy(struct bpf_sock_addr *ctx)
{
    const __u32 key = 0;
    const struct proxy_endpoint *endpoint =
        bpf_map_lookup_elem(&proxy_endpoint_map, &key);

    if (endpoint == 0)
        return 0;

    return ctx->family == SHADOW_AF_INET &&
           ctx->type == SHADOW_SOCK_STREAM &&
           ctx->protocol == IPPROTO_TCP &&
           ctx->user_ip4 == endpoint->ipv4 &&
           ctx->user_port == bpf_htons(endpoint->port);
}

SEC("cgroup/connect4")
int shadow_allow_proxy4(struct bpf_sock_addr *ctx)
{
    return is_allowed_proxy(ctx);
}

SEC("cgroup/connect6")
int shadow_deny_ipv6(struct bpf_sock_addr *ctx)
{
    (void)ctx;
    return 0;
}

char LICENSE[] SEC("license") = "GPL";
