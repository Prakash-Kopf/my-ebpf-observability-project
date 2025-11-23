#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>

char LICENSE[] SEC("license") = "GPL";

/* global counters: 0=ttl_bad, 1=len_bad, 2=ip_csum_bad */
enum { STAT_TTL_BAD=0, STAT_LEN_BAD=1, STAT_IPCSUM_BAD=2, STAT_MAX=3 };
struct { __uint(type, BPF_MAP_TYPE_ARRAY); __uint(max_entries, STAT_MAX);
  __type(key, __u32); __type(value, __u64); } tc_ingress_stats SEC(".maps");

/* per-flow 5-tuple key + value */
struct flow_key { __u32 saddr, daddr; __u16 sport, dport; __u8 proto; } __attribute__((packed));
struct flow_val { __u64 ttl_bad, len_bad, ip_csum_bad; };

struct { __uint(type, BPF_MAP_TYPE_LRU_HASH); __uint(max_entries, 4096);
  __type(key, struct flow_key); __type(value, struct flow_val); } flow_errs SEC(".maps");

static __always_inline void bump_global(__u32 i){
  __u64 *v=bpf_map_lookup_elem(&tc_ingress_stats,&i); if(v) __sync_fetch_and_add(v,1);
}

static __always_inline void bump_flow(struct flow_key *k, __u32 which){
  struct flow_val init = {};
  struct flow_val *fv = bpf_map_lookup_elem(&flow_errs, k);
  if (!fv) fv = bpf_map_update_elem(&flow_errs, k, &init, BPF_NOEXIST) ? NULL
                                 : bpf_map_lookup_elem(&flow_errs, k);
  if (!fv) return;
  if (which==STAT_TTL_BAD) __sync_fetch_and_add(&fv->ttl_bad, 1);
  else if (which==STAT_LEN_BAD) __sync_fetch_and_add(&fv->len_bad, 1);
  else if (which==STAT_IPCSUM_BAD) __sync_fetch_and_add(&fv->ip_csum_bad, 1);
}

/* fold 32-bit to 16-bit inverse sum (0 => OK) */
static __always_inline __u16 csum_fold_inv(__u32 s){
  s=(s&0xffff)+(s>>16); s=(s&0xffff)+(s>>16); return ~s;
}

/* tiny IPv4 + L4 parser (net header) */
SEC("tc/ingress")
int tc_ingress(struct __sk_buff *skb){
  if (skb->protocol != bpf_htons(0x0800)) return BPF_OK; /* IPv4 only */

  __u8 ip[60];
  if (bpf_skb_load_bytes_relative(skb, 0, ip, 20, BPF_HDR_START_NET) < 0) return BPF_OK;

  __u8 ihl = ip[0] & 0x0f, ttl = ip[8], proto = ip[9];
  __u16 tot = ((__u16)ip[2]<<8)|ip[3], hlen = (__u16)ihl*4;

  /* L4 ports if TCP/UDP */
  __u16 sport=0, dport=0;
  if ((proto==6 || proto==17) && hlen >= 20) {
    __u8 l4[4];
    if (bpf_skb_load_bytes_relative(skb, hlen, l4, 4, BPF_HDR_START_NET) == 0) {
      sport = ((__u16)l4[0]<<8)|l4[1]; dport = ((__u16)l4[2]<<8)|l4[3];
    }
  }

  /* make flow key */
  struct flow_key fk = {};
  __u32 saddr = ((__u32)ip[12]<<24)|((__u32)ip[13]<<16)|((__u32)ip[14]<<8)|ip[15];
  __u32 daddr = ((__u32)ip[16]<<24)|((__u32)ip[17]<<16)|((__u32)ip[18]<<8)|ip[19];
  fk.saddr = bpf_htonl(saddr); fk.daddr = bpf_htonl(daddr);
  fk.sport = sport; fk.dport = dport; fk.proto = proto;

  /* checks */
  if (ttl <= 1) { bump_global(STAT_TTL_BAD); bump_flow(&fk, STAT_TTL_BAD); }

  if (hlen > tot) { bump_global(STAT_LEN_BAD); bump_flow(&fk, STAT_LEN_BAD); return BPF_OK; }

  if (hlen > 20) {
    if (hlen > sizeof(ip)) return BPF_OK;
    if (bpf_skb_load_bytes_relative(skb, 0, ip, hlen, BPF_HDR_START_NET) < 0) return BPF_OK;
  }
  __u32 sum = bpf_csum_diff(NULL, 0, (__be32*)ip, hlen, 0);
  if (csum_fold_inv(sum) != 0) { bump_global(STAT_IPCSUM_BAD); bump_flow(&fk, STAT_IPCSUM_BAD); }

  return BPF_OK;
}
