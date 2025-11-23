// bpf/tp.bpf.c
#define NETMON_BPF
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_endian.h>

char LICENSE[] SEC("license") = "Dual BSD/GPL";

/* ---- keys ---- */

struct flow_key_v4 {
    __u32 saddr;
    __u32 daddr;
    __u16 sport;     // host order
    __u16 dport;     // host order
    __u8  proto;     // 6=tcp,17=udp,1=icmp...
    __u8  pad0;
    __u16 pad1;
    __u32 ifindex;   // bound dev if (may be 0)
};

struct rst_key_v4 {
    struct flow_key_v4 fk;
    __u8 dir;        // 0=in, 1=out, 2=unk
    __u8 pad[3];
};

struct state_key {
    __u8 prev;
    __u8 new;
    __u16 pad;
};

struct kfree_key {
    __u32 ifindex;
    __u16 reason;
    __u16 pad;
};

/* ---- maps (pinned by userland) ---- */

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 65536);
    __type(key, struct flow_key_v4);
    __type(value, __u64);
} tcp_retx SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 65536);
    __type(key, struct rst_key_v4);
    __type(value, __u64);
} tcp_reset SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 4096);
    __type(key, struct state_key);
    __type(value, __u64);
} sock_states SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 16384);
    __type(key, struct kfree_key);
    __type(value, __u64);
} kfree_reasons SEC(".maps");

/* ---- helpers ---- */

static __always_inline int fill_fk_from_sk(struct sock *sk, struct flow_key_v4 *fk)
{
    if (!sk || !fk) return -1;

    __u16 dport_be = 0;
    __u32 saddr = 0, daddr = 0;
    __u16 sport = 0;
    __u8  proto = 0;
    __u32 ifi = 0;

    // Common fields (CO-RE)
    saddr = BPF_CORE_READ(sk, __sk_common.skc_rcv_saddr);
    daddr = BPF_CORE_READ(sk, __sk_common.skc_daddr);
    dport_be = BPF_CORE_READ(sk, __sk_common.skc_dport);
    sport = BPF_CORE_READ(sk, __sk_common.skc_num);
    proto = BPF_CORE_READ(sk, sk_protocol);
    ifi = BPF_CORE_READ(sk, __sk_common.skc_bound_dev_if);

    fk->saddr = saddr;
    fk->daddr = daddr;
    fk->sport = sport;                 // already host order
    fk->dport = bpf_ntohs(dport_be);   // convert to host
    fk->proto = proto;
    fk->ifindex = ifi;
    fk->pad0 = 0; fk->pad1 = 0;

    return 0;
}

static __always_inline void bump64(void *map, const void *key)
{
    __u64 one = 1, *p;
    p = bpf_map_lookup_elem(map, key);
    if (p) __sync_fetch_and_add(p, 1);
    else bpf_map_update_elem(map, key, &one, BPF_ANY);
}

/* ---- tracepoints ---- */

SEC("tracepoint/tcp/tcp_retransmit_skb")
int on_tcp_retransmit_skb(const void *ctx)
{
    struct sock *sk = (struct sock *)BPF_CORE_READ((const struct trace_event_raw_tcp_event_sk*)ctx, skaddr);
    struct flow_key_v4 fk = {};
    if (fill_fk_from_sk(sk, &fk) == 0 && fk.proto == 6)
        bump64(&tcp_retx, &fk);
    return 0;
}

SEC("tracepoint/tcp/tcp_receive_reset")
int on_tcp_receive_reset(const void *ctx)
{
    // Same as retransmit, add dir=unknown (2); exporter can infer if needed.
    struct sock *sk = (struct sock *)BPF_CORE_READ((const struct trace_event_raw_tcp_event_sk*)ctx, skaddr);
    struct flow_key_v4 fk = {};
    if (fill_fk_from_sk(sk, &fk) == 0 && fk.proto == 6) {
        struct rst_key_v4 k = {.fk = fk, .dir = 2};
        bump64(&tcp_reset, &k);
    }
    return 0;
}

SEC("tracepoint/sock/inet_sock_set_state")
int on_inet_sock_set_state(const void *ctx)
{
    const struct trace_event_raw_inet_sock_set_state *e = ctx;
    struct state_key k = {
        .prev = e->oldstate,
        .new  = e->newstate,
    };
    bump64(&sock_states, &k);
    return 0;
}

SEC("tracepoint/skb/kfree_skb_reason")
int on_kfree_skb_reason(const void *ctx)
{
    const struct trace_event_raw_kfree_skb *e = ctx;
    __u16 reason = e->reason;  // skb_drop_reason
    __u32 ifidx = 0;

    // skb may be NULL; guard reads
    struct sk_buff *skb = (struct sk_buff *)e->skbaddr;
    if (skb) {
        struct net_device *dev = BPF_CORE_READ(skb, dev);
        if (dev) ifidx = BPF_CORE_READ(dev, ifindex);
    }

    struct kfree_key k = { .ifindex = ifidx, .reason = reason };
    bump64(&kfree_reasons, &k);
    return 0;
}

