#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>

char LICENSE[] SEC("license") = "GPL";

/* Per-CPU array of 256 counters, indexed by skb_drop_reason (u16) */
struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 256);
    __type(key, __u32);
    __type(value, __u64);
} drops_by_reason SEC(".maps");

/* Correct BTF tracepoint signature for skb:kfree_skb_reason */
SEC("tracepoint/skb/kfree_skb_reason")
int tp_kfree_skb_reason(struct trace_event_raw_kfree_skb *ctx)
{
    __u16 r = ctx->reason;
    __u32 key = r < 256 ? r : 255; /* clamp just in case */
    __u64 *val = bpf_map_lookup_elem(&drops_by_reason, &key);
    if (val)
        __sync_fetch_and_add(val, 1);
    return 0;
}

/* Fallback for kernels without kfree_skb_reason: just count "unknown" bin (255) */
SEC("tracepoint/skb/kfree_skb")
int tp_kfree_skb(struct trace_event_raw_kfree_skb *ctx)
{
    __u32 key = 255;
    __u64 *val = bpf_map_lookup_elem(&drops_by_reason, &key);
    if (val) __sync_fetch_and_add(val, 1);
    return 0;
}
