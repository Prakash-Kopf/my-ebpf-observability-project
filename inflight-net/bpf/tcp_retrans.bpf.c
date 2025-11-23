#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
char LICENSE[] SEC("license") = "GPL";

/* single counter (index 0) for total TCP retransmit events */
struct {
  __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
  __uint(max_entries, 1);
  __type(key, __u32);
  __type(value, __u64);
} tcp_retx SEC(".maps");

/* tracepoint exists on modern kernels; we don't need its fields here */
SEC("tracepoint/tcp/tcp_retransmit_skb")
int tp_tcp_retx(void *ctx)
{
  __u32 k = 0;
  __u64 *v = bpf_map_lookup_elem(&tcp_retx, &k);
  if (v) __sync_fetch_and_add(v, 1);
  return 0;
}
