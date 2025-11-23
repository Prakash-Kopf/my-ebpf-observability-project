#define NETMON_BPF
#include <vmlinux.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>
#include "netmon.h"

char LICENSE[] SEC("license") = "Dual BSD/GPL";

/* In case protocol macros aren't visible via vmlinux.h */
#ifndef IPPROTO_TCP
#define IPPROTO_TCP 6
#endif
#ifndef IPPROTO_UDP
#define IPPROTO_UDP 17
#endif

/* ===== Maps ===== */

/* Per-CPU ifindex -> packet counter (TC sanity/keep) */
struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_HASH);
    __type(key, __u32);
    __type(value, __u64);
    __uint(max_entries, 128);
} if_pkts SEC(".maps");

/* Per-CPU drop reason counters: key(ifindex,reason) -> count */
struct drop_key {
    __u32 ifindex;
    __u32 reason;
};
struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_HASH);
    __type(key, struct drop_key);
    __type(value, __u64);
    __uint(max_entries, 4096);
} drop_counts SEC(".maps");

/* LRU per-flow stats (bounded memory) */
struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __type(key, struct flow_key_v4);
    __type(value, struct nm_flow_stats);
    __uint(max_entries, 16384);
} flow_lru SEC(".maps");

/* Ring buffer for significant events */
struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 256 * 1024);
} events SEC(".maps");

/* ===== Helpers ===== */

static __always_inline __u16 fold_csum(__u32 csum)
{
    csum = (csum & 0xffff) + (csum >> 16);
    csum = (csum & 0xffff) + (csum >> 16);
    return ~csum;
}

static __always_inline int parse_ipv4(struct __sk_buff *skb,
                                      struct flow_key_v4 *k,
                                      struct iphdr *iph,
                                      __u16 *ihl_bytes,
                                      __u16 *tot_len)
{
    /* Ethernet header: 14 bytes */
    __u16 off = 14;
    if (bpf_skb_load_bytes(skb, off, iph, sizeof(*iph)) < 0)
        return -1;
    if (iph->version != 4)
        return -1;
    __u16 ihl = (iph->ihl & 0xF);
    if (ihl < 5) return -1;
    *ihl_bytes = ihl * 4;
    *tot_len = bpf_ntohs(iph->tot_len);

    k->saddr = iph->saddr;
    k->daddr = iph->daddr;
    k->proto = iph->protocol;
    k->dscp  = (iph->tos >> 2);
    return 0;
}

static __always_inline void update_if_pkt(__u32 ifindex)
{
    __u64 *cnt = bpf_map_lookup_elem(&if_pkts, &ifindex);
    __u64 one = 1;
    if (cnt) (*cnt)++; else bpf_map_update_elem(&if_pkts, &ifindex, &one, BPF_ANY);
}

static __always_inline struct nm_flow_stats *get_flow(struct flow_key_v4 *k)
{
    struct nm_flow_stats *st = bpf_map_lookup_elem(&flow_lru, k);
    if (!st) {
        struct nm_flow_stats zero = {};
        bpf_map_update_elem(&flow_lru, k, &zero, BPF_NOEXIST);
        st = bpf_map_lookup_elem(&flow_lru, k);
    }
    return st;
}

static __always_inline void emit_hdr_evt(__u8 which, struct flow_key_v4 *k, __u32 pkt_len)
{
    struct netmon_event *e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
    if (!e) return;
    e->ts_ns = bpf_ktime_get_ns();
    e->kind = EVT_HDR_ANOM;
    e->hdr.k = *k;
    e->hdr.which = which;
    e->hdr.pkt_len = pkt_len;
    bpf_ringbuf_submit(e, 0);
}

/* ===== TC ingress: parse IPv4 & flag header anomalies ===== */
SEC("tc")
int tc_ingress(struct __sk_buff *skb)
{
    __u32 ifindex = skb->ifindex;
    update_if_pkt(ifindex);

    struct iphdr iph = {};
    struct flow_key_v4 k = {.ifindex = ifindex};
    __u16 ihl_b = 0, tot_len = 0;

    if (parse_ipv4(skb, &k, &iph, &ihl_b, &tot_len) < 0)
        return 0;

    /* Ports if TCP/UDP */
    if (k.proto == IPPROTO_TCP || k.proto == IPPROTO_UDP) {
        __u16 ports[2] = {};
        if (bpf_skb_load_bytes(skb, 14 + ihl_b, &ports, sizeof(ports)) == 0) {
            k.sport = ports[0];
            k.dport = ports[1];
        }
    }

    /* Basic header validation */
    int bad = 0;
    if (tot_len < ihl_b || tot_len > skb->len) {
        bad = 2; /* len */
    }

    if (!bad && iph.ttl <= 1) {
        bad = 3; /* ttl */
    }

    /* Fragment detection */
    __u16 frag_off = bpf_ntohs(iph.frag_off);
    if (!bad && ((frag_off & 0x1FFF) != 0 || (frag_off & 0x2000))) {
        struct nm_flow_stats *st = get_flow(&k);
        if (st) {
        __sync_fetch_and_add(&st->rx_pkts, 1);
 st->frags++; st->last_ts_ns = bpf_ktime_get_ns(); }
        emit_hdr_evt(4, &k, skb->len);
    }

    /* IPv4 header checksum verify */
    if (!bad) {
        long csum = bpf_csum_diff(NULL, 0, (__be32 *)&iph, (__u32)ihl_b, 0);
        if (csum >= 0) {
            __u16 folded = fold_csum((__u32)csum);
            if (folded != 0xFFFF) bad = 1; /* csum */
        }
    }

    if (bad) {
        struct nm_flow_stats *st = get_flow(&k);
        if (st) {
        __sync_fetch_and_add(&st->rx_pkts, 1);

            if (bad == 1) st->bad_ip_csum++;
            else if (bad == 2) st->bad_len++;
            else if (bad == 3) st->ttl_bad++;
            st->last_ts_ns = bpf_ktime_get_ns();
        }
        emit_hdr_evt((__u8)bad, &k, skb->len);
    } else {
        struct nm_flow_stats *st = get_flow(&k);
        if (st) {
            st->rx_pkts++;
            st->last_ts_ns = bpf_ktime_get_ns();
        }
    }

    return 0; /* TC_ACT_OK */
}

/* ===== fentry: kfree_skb_reason() => drop reason per ifindex ===== */
SEC("fentry/kfree_skb_reason")
int BPF_PROG(on_kfree_skb_reason, struct sk_buff *skb, int reason)
{
    if (!skb)
        return 0;

    struct net_device *dev = NULL;
    BPF_CORE_READ_INTO(&dev, skb, dev);
    __u32 ifindex = 0;
    if (dev)
        BPF_CORE_READ_INTO(&ifindex, dev, ifindex);

    struct drop_key dk = { .ifindex = ifindex, .reason = (__u32)reason };
    __u64 *cnt = bpf_map_lookup_elem(&drop_counts, &dk);
    __u64 one = 1;
    if (cnt) (*cnt)++; else bpf_map_update_elem(&drop_counts, &dk, &one, BPF_ANY);

    if (((cnt ? *cnt : 1) & 1023) == 1) {
        struct netmon_event *e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
        if (e) {
            e->ts_ns = bpf_ktime_get_ns();
            e->kind = EVT_DROP_REASON;
            e->drop.ifindex = ifindex;
            e->drop.reason = (__u32)reason;
            bpf_ringbuf_submit(e, 0);
        }
    }
    return 0;
}

/* ===== fentry: tcp_retransmit_skb() => retrans per flow ===== */
SEC("fentry/tcp_retransmit_skb")
int BPF_PROG(on_tcp_retransmit_skb, struct sock *sk, struct sk_buff *skb, int segs)
{
    if (!sk) return 0;

    /* Use sk->__sk_common fields for portability */
    __u32 saddr = BPF_CORE_READ(sk, __sk_common.skc_rcv_saddr);
    __u32 daddr = BPF_CORE_READ(sk, __sk_common.skc_daddr);
    __u16 sport = BPF_CORE_READ(sk, __sk_common.skc_num);
    __be16 dport_be = BPF_CORE_READ(sk, __sk_common.skc_dport);

    struct flow_key_v4 k = {
        .saddr = saddr,
        .daddr = daddr,
        .sport = sport,                 /* host order */
        .dport = dport_be,              /* big-endian; userspace prints ntohs() */
        .proto = IPPROTO_TCP,
        .dscp  = 0,
        .ifindex = 0,
    };
    struct nm_flow_stats *st = get_flow(&k);
    if (st) {
        st->tcp_retrans++;
        st->last_ts_ns = bpf_ktime_get_ns();
    }

    struct netmon_event *e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
    if (e) {
        e->ts_ns = bpf_ktime_get_ns();
        e->kind = EVT_TCP_RETRANS;
        e->rtx.k = k;
        bpf_ringbuf_submit(e, 0);
    }
    return 0;
}
