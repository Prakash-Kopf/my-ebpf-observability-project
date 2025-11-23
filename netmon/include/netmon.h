#pragma once

/* -------- Type glue --------
 * In BPF (kernel) build, vmlinux.h defines __u8/__u16/__u32/__u64.
 * In userspace, pull them from <linux/types.h> (already included by <linux/bpf.h>).
 */
#ifdef NETMON_BPF
  /* nothing */
#else
  #include <linux/types.h>
#endif

/* 5-tuple (IPv4) + ifindex + DSCP */
struct flow_key_v4 {
    __u32 saddr;
    __u32 daddr;
    __u16 sport;
    __u16 dport;
    __u8  proto;    /* IPPROTO_* */
    __u8  dscp;     /* 0..63 */
    __u16 pad;
    __u32 ifindex;
};

/* Flow stats stored in LRU hash. Keep in sync with BPF and exporter. */
struct nm_flow_stats {
    __u64 rx_pkts;          /* counted at TC ingress */
    __u64 bad_ip_csum;
    __u64 bad_len;
    __u64 ttl_bad;
    __u64 frags;
    __u64 tcp_retrans;

    __u64 last_ts_ns;       /* last update time (ns) */
    __u64 drops;            /* total drops seen for this flow */
    __u32 last_drop_reason; /* skb_drop_reason last observed */
    __u32 _pad2;
};

/* Ring buffer events */
enum netmon_evt_kind {
    EVT_HDR_ANOM     = 1,   /* header anomaly */
    EVT_DROP_REASON  = 2,   /* kfree_skb_reason */
    EVT_TCP_RETRANS  = 3,   /* tcp_retransmit_skb */
};

/* payloads carried via ringbuf */
struct nm_hdr_anom_evt {
    struct flow_key_v4 k;
    __u16 pkt_len;
    __u8  which;  /* 1=bad_ip_csum, 2=bad_len, 3=ttl_low, 4=frag */
    __u8  pad;
};

struct nm_drop_evt {
    __u32 ifindex;
    __u32 reason;
};

struct nm_tcp_rtx_evt {
    struct flow_key_v4 k;
};

/* top-level event sent via ringbuf */
struct netmon_event {
    __u64 ts_ns;
    __u32 kind;   /* enum netmon_evt_kind */
    __u32 _pad;
    union {
        struct nm_hdr_anom_evt hdr;
        struct nm_drop_evt     drop;
        struct nm_tcp_rtx_evt  rtx;
    };
};
