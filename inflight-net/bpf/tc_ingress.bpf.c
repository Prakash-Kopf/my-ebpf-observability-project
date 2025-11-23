#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>

/* Minimal constants (avoid userspace headers) */
#define ETH_P_IP     0x0800
#define IPPROTO_TCP  6
#define IPPROTO_UDP  17

char LICENSE[] SEC("license") = "GPL";

/* counters: 0=ttl_bad, 1=len_bad, 2=ip_csum_bad */
enum { STAT_TTL_BAD=0, STAT_LEN_BAD=1, STAT_IPCSUM_BAD=2, STAT_MAX=3 };

struct {
  __uint(type, BPF_MAP_TYPE_ARRAY);
  __uint(max_entries, STAT_MAX);
  __type(key, __u32);
  __type(value, __u64);
} tc_ingress_stats SEC(".maps");

static __always_inline void bump(__u32 i){
  __u64 *v = bpf_map_lookup_elem(&tc_ingress_stats, &i);
  if (v) __sync_fetch_and_add(v, 1);
}

/* per-flow 5-tuple + counters */
struct flow_key {
  __u32 saddr, daddr;
  __u16 sport, dport;
  __u8  proto;
} __attribute__((packed));

struct flow_val {
  __u64 ttl_bad, len_bad, ip_csum_bad;
};

struct {
  __uint(type, BPF_MAP_TYPE_LRU_HASH);
  __uint(max_entries, 4096);
  __type(key, struct flow_key);
  __type(value, struct flow_val);
} flow_errs SEC(".maps");

/* fold 32-bit sum to 16-bit and return ~sum (0 => OK) */
static __always_inline __u16 csum_fold_inv(__u32 sum){
  sum = (sum & 0xffff) + (sum >> 16);
  sum = (sum & 0xffff) + (sum >> 16);
  return ~sum;
}

/* Load IPv4 header into ip[], return ihl bytes or 0 if not IPv4 */
static __always_inline __u16 load_ipv4(struct __sk_buff *skb, __u8 *ip, __u16 *tot_len, __u8 *proto){
  if (skb->protocol != bpf_htons(ETH_P_IP)) return 0;
  if (bpf_skb_load_bytes_relative(skb, 0, ip, 20, BPF_HDR_START_NET) < 0) return 0;
  __u8 ihl  = ip[0] & 0x0f;
  __u16 hlen = (__u16)ihl * 4;
  *proto   = ip[9];
  *tot_len = ((__u16)ip[2] << 8) | ip[3];
  if (hlen > 20) {
    if (hlen > 60) return 0;
    if (bpf_skb_load_bytes_relative(skb, 0, ip, hlen, BPF_HDR_START_NET) < 0) return 0;
  }
  return hlen;
}

/* Safely fetch TCP/UDP ports using the helper (no stack var-offset reads) */
static __always_inline void parse_l4_ports(struct __sk_buff *skb, __u16 hlen, __u8 proto,
                                           __u16 *sport, __u16 *dport){
  *sport = 0; *dport = 0;
  if (proto != IPPROTO_TCP && proto != IPPROTO_UDP) return;

  union {
    __u32 u32;
    struct { __u16 s, d; } __attribute__((packed)) p;
  } tmp = {0};

  /* Read 4 bytes starting at network header + hlen */
  if (bpf_skb_load_bytes_relative(skb, hlen, &tmp.u32, sizeof(tmp.u32), BPF_HDR_START_NET) < 0)
    return;

  *sport = tmp.p.s;
  *dport = tmp.p.d;
}

static __always_inline int handle_skb(struct __sk_buff *skb){
  __u8 ip[60], proto=0; __u16 tot=0;
  __u16 hlen = load_ipv4(skb, ip, &tot, &proto);
  if (!hlen) return BPF_OK;

  __u8 ttl = ip[8];
  if (ttl <= 1) bump(STAT_TTL_BAD);
  if (hlen > tot) bump(STAT_LEN_BAD);
  __u32 sum = bpf_csum_diff(NULL, 0, (__be32*)ip, hlen, 0);
  if (csum_fold_inv(sum) != 0) bump(STAT_IPCSUM_BAD);

  /* per-flow accounting */
  struct flow_key k = {};
  k.saddr = *(__u32*)&ip[12];
  k.daddr = *(__u32*)&ip[16];
  k.proto = proto;

  __u16 sport=0, dport=0;
  parse_l4_ports(skb, hlen, proto, &sport, &dport);
  k.sport = sport; k.dport = dport;

  struct flow_val *fv = bpf_map_lookup_elem(&flow_errs, &k);
  if (!fv) {
    struct flow_val zero = {};
    bpf_map_update_elem(&flow_errs, &k, &zero, BPF_NOEXIST);
    fv = bpf_map_lookup_elem(&flow_errs, &k);
    if (!fv) return BPF_OK;
  }
  if (ttl <= 1) __sync_fetch_and_add(&fv->ttl_bad, 1);
  if (hlen > tot) __sync_fetch_and_add(&fv->len_bad, 1);
  if (csum_fold_inv(sum) != 0) __sync_fetch_and_add(&fv->ip_csum_bad, 1);

  return BPF_OK;
}

SEC("tc/ingress") int tc_ingress(struct __sk_buff *skb){ return handle_skb(skb); }
SEC("tc/egress")  int tc_egress (struct __sk_buff *skb){ return handle_skb(skb); }
