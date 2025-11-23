#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#ifndef FLOWS_MIN_PKTS
#define FLOWS_MIN_PKTS 1
#endif
#include <fcntl.h>
#include <linux/bpf.h>
#ifndef FLOWS_MIN_PKTS
#define FLOWS_MIN_PKTS 1
#endif
#include <net/if.h>
#include <netinet/in.h>
#ifndef FLOWS_MIN_PKTS
#define FLOWS_MIN_PKTS 1
#endif
#include <signal.h>
#include <stdio.h>
#ifndef FLOWS_MIN_PKTS
#define FLOWS_MIN_PKTS 1
#endif
#include <stdlib.h>
#include <stdarg.h>
#ifndef FLOWS_MIN_PKTS
#define FLOWS_MIN_PKTS 1
#endif
#include <string.h>
#include <sys/socket.h>
#ifndef FLOWS_MIN_PKTS
#define FLOWS_MIN_PKTS 1
#endif
#include <sys/stat.h>
#include <sys/types.h>
#ifndef FLOWS_MIN_PKTS
#define FLOWS_MIN_PKTS 1
#endif
#include <unistd.h>

#ifndef FLOWS_MIN_PKTS
#define FLOWS_MIN_PKTS 1
#endif
#include <bpf/bpf.h>
#include <bpf/libbpf.h>
#ifndef FLOWS_MIN_PKTS
#define FLOWS_MIN_PKTS 1
#endif

#include "netmon.h"

#ifndef FLOWS_MIN_PKTS
#define FLOWS_MIN_PKTS 1
#endif
static volatile int exiting = 0;
static void on_sigint(int sig){ (void)sig; exiting = 1; }

/* write() with -Werror friendliness */
static int write_full(int fd, const void *buf, size_t len) {
    const char *p = (const char *)buf; size_t left = len;
    while (left > 0) {
        ssize_t n = write(fd, p, left);
        if (n < 0) { if (errno == EINTR) continue; return -1; }
        left -= (size_t)n; p += n;
    }
    return 0;
}

struct sbuf { char* data; size_t len, cap; };
static void sb_init(struct sbuf* b){ b->data=NULL;b->len=0;b->cap=0; }
static void sb_puts(struct sbuf* b, const char* s){
    size_t n=strlen(s);
    if (b->len+n+1>b->cap){ b->cap = (b->len+n+1)*2; b->data=realloc(b->data,b->cap); }
    if (!b->data) return;
    memcpy(b->data+b->len, s, n); b->len+=n; b->data[b->len]=0;
}
static void sb_printf(struct sbuf* b, const char* fmt, ...){
    va_list ap; va_start(ap,fmt);
    char tmp[1024]; int n=vsnprintf(tmp,sizeof(tmp),fmt,ap); va_end(ap);
    if (n<0) return;
    if ((size_t)n >= sizeof(tmp)) { char *big=malloc(n+1); if(!big)return; va_start(ap,fmt); vsnprintf(big,n+1,fmt,ap); va_end(ap); sb_puts(b,big); free(big); }
    else sb_puts(b,tmp);
}

static const char* ifname(__u32 idx, char buf[IF_NAMESIZE]) {
    if_indextoname(idx, buf) ? (void)0 : snprintf(buf, IF_NAMESIZE, "if%u", idx);
    return buf;
}

static int sum_percpu_u64(int mapfd, const void* key, unsigned long long* out){
    int ncpu = libbpf_num_possible_cpus();
    __u64* vals = calloc(ncpu, sizeof(__u64));
    if (!vals) return -ENOMEM;
    int rc = bpf_map_lookup_elem(mapfd, key, vals);
    if (rc==0){
        unsigned long long s=0; for (int i=0;i<ncpu;i++) s+=vals[i];
        *out = s;
    }
    free(vals);
    return rc;
}

/* ---------- Human names for the common skb_drop_reason codes we see ---------- */
/* Lowercase + underscores so they are nice label values. */
static const char* reason_name(unsigned r){
    switch (r) {
        case 2:  return "not_specified";           /* commonly seen on lo */
        case 3:  return "no_socket";
        case 29: return "socket_backlog";
        case 31: return "tcp_abort_on_data";
        case 43: return "tcp_invalid_ack_sequence";
        case 82: return "tap_filter";
        default: break;
    }
    /* Fallback: stable generic label */
    static char buf[32];
    snprintf(buf, sizeof(buf), "reason_%u", r);
    return buf;
}
/* --------------------------------------------------------------------------- */

/* For /flows sorting */
struct flow_row { struct flow_key_v4 k; struct nm_flow_stats st; };
static int cmp_rows(const void* a, const void* b){
    const struct flow_row *ra=(const struct flow_row*)a, *rb=(const struct flow_row*)b;
    if (ra->st.rx_pkts < rb->st.rx_pkts) return 1;
    if (ra->st.rx_pkts > rb->st.rx_pkts) return -1;
    return 0;
}

/* Aggregation helpers (plain C) */
struct agg { __u32 ifindex; unsigned long long bad_ip_csum,bad_len,ttl_bad,frags; };
struct dscp_bucket { __u32 ifindex; __u8 dscp; unsigned long long pkts; };

static struct agg* upsert_if(struct agg **aggs, int *naggs, __u32 ifindex){
    for (int i=0;i<*naggs;i++) if ((*aggs)[i].ifindex==ifindex) return &(*aggs)[i];
    int newn = *naggs + 1;
    struct agg *tmp = realloc(*aggs, newn * sizeof(**aggs));
    if (!tmp) return NULL;
    *aggs = tmp;
    memset(&(*aggs)[*naggs], 0, sizeof(**aggs));
    (*aggs)[*naggs].ifindex = ifindex;
    *naggs = newn;
    return &(*aggs)[newn-1];
}

static void bump_dscp(struct dscp_bucket **db, size_t *ndb, size_t *capdb,
                      __u32 ifindex, __u8 dscp, unsigned long long pkts){
    for (size_t i=0;i<*ndb;i++){
        if ((*db)[i].ifindex==ifindex && (*db)[i].dscp==dscp){
            (*db)[i].pkts += pkts;
            return;
        }
    }
    if (*ndb == *capdb){
        size_t newcap = *capdb ? (*capdb * 2) : 128;
        struct dscp_bucket *tmp = realloc(*db, newcap * sizeof(**db));
        if (!tmp) return;
        *db = tmp; *capdb = newcap;
    }
    (*db)[*ndb].ifindex = ifindex;
    (*db)[*ndb].dscp = dscp;
    (*db)[*ndb].pkts = pkts;
    (*ndb)++;
}

static void scrape_build_metrics(struct sbuf* out)
{
    int fd_if   = bpf_obj_get("/sys/fs/bpf/netmon/if_pkts");
    int fd_drop = bpf_obj_get("/sys/fs/bpf/netmon/drop_counts");
    int fd_flow = bpf_obj_get("/sys/fs/bpf/netmon/flow_lru");

    /* per-if packet counts */
    sb_puts(out, "# HELP netmon_if_pkts_total Packets seen at TC ingress per interface\n");
    sb_puts(out, "# TYPE netmon_if_pkts_total counter\n");
    if (fd_if >= 0) {
        __u32 key=0, next;
        int rc = bpf_map_get_next_key(fd_if, NULL, &next);
        while (rc==0){
            unsigned long long v=0;
            if (sum_percpu_u64(fd_if, &next, &v)==0){
                char ifn[IF_NAMESIZE]; ifname(next, ifn);
                sb_printf(out, "netmon_if_pkts_total{if=\"%s\"} %llu\n", ifn, v);
            }
            key=next; rc = bpf_map_get_next_key(fd_if, &key, &next);
        }
    }

    /* drop reasons (always with rname label) */
    sb_puts(out, "\n# HELP netmon_drop_total Kernel drop reasons per interface (skb_drop_reason)\n");
    sb_puts(out, "# TYPE netmon_drop_total counter\n");
    if (fd_drop >= 0) {
        struct drop_key { __u32 ifindex, reason; } key={}, nxt={};
        int rc = bpf_map_get_next_key(fd_drop, NULL, &nxt);
        while (rc==0){
            unsigned long long v=0;
            if (sum_percpu_u64(fd_drop, &nxt, &v)==0){
                const char *rn = reason_name(nxt.reason);
                char ifn[IF_NAMESIZE]; ifname(nxt.ifindex, ifn);
                sb_printf(out, "netmon_drop_total{if=\"%s\",reason=\"%u\",rname=\"%s\"} %llu\n",
                          ifn, nxt.reason, rn ? rn : "unknown", v);
            }
            key=nxt; rc = bpf_map_get_next_key(fd_drop, &key, &nxt);
        }
    }

    /* Aggregate from flow_lru: anomalies, retrans, DSCP rollups */
    sb_puts(out, "\n# HELP netmon_hdr_anomaly_total Header anomalies per interface (csum,len,ttl,frag)\n");
    sb_puts(out, "# TYPE netmon_hdr_anomaly_total counter\n");
    sb_puts(out, "# HELP netmon_tcp_retrans_total TCP retransmissions (aggregate)\n");
    sb_puts(out, "# TYPE netmon_tcp_retrans_total counter\n");
    sb_puts(out, "# HELP netmon_dscp_total_current_flows Packets per interface and DSCP (aggregated from current flows)\n");
    sb_puts(out, "# TYPE netmon_dscp_total_current_flows counter\n");

    if (fd_flow >= 0) {
        struct flow_key_v4 k = {}, kn = {};
        struct nm_flow_stats st = {};
        int rc = bpf_map_get_next_key(fd_flow, NULL, &kn);

        struct agg *aggs = NULL; int naggs = 0;
        struct dscp_bucket *db = NULL; size_t ndb = 0, capdb = 0;
        unsigned long long tcp_rtx_total = 0;

        while (rc==0) {
            if (bpf_map_lookup_elem(fd_flow, &kn, &st)==0) {
                struct agg* a = upsert_if(&aggs, &naggs, kn.ifindex);
                if (a) {
                    a->bad_ip_csum += st.bad_ip_csum;
                    a->bad_len     += st.bad_len;
                    a->ttl_bad     += st.ttl_bad;
                    a->frags       += st.frags;
                }
                tcp_rtx_total  += st.tcp_retrans;

                if (st.rx_pkts) bump_dscp(&db, &ndb, &capdb, kn.ifindex, kn.dscp, st.rx_pkts);
            }
            k = kn; rc = bpf_map_get_next_key(fd_flow, &k, &kn);
        }

        for (int i=0;i<naggs;i++){
            char ifn[IF_NAMESIZE]; ifname(aggs[i].ifindex, ifn);
            if (aggs[i].bad_ip_csum) sb_printf(out, "netmon_hdr_anomaly_total{if=\"%s\",type=\"bad_ip_csum\"} %llu\n", ifn, aggs[i].bad_ip_csum);
            if (aggs[i].bad_len)     sb_printf(out, "netmon_hdr_anomaly_total{if=\"%s\",type=\"bad_len\"} %llu\n", ifn, aggs[i].bad_len);
            if (aggs[i].ttl_bad)     sb_printf(out, "netmon_hdr_anomaly_total{if=\"%s\",type=\"ttl_low\"} %llu\n", ifn, aggs[i].ttl_bad);
            if (aggs[i].frags)       sb_printf(out, "netmon_hdr_anomaly_total{if=\"%s\",type=\"frag\"} %llu\n", ifn, aggs[i].frags);
        }
        sb_printf(out, "netmon_tcp_retrans_total %llu\n", tcp_rtx_total);

        for (size_t i=0;i<ndb;i++){
            char ifn[IF_NAMESIZE]; ifname(db[i].ifindex, ifn);
            sb_printf(out, "netmon_dscp_total_current_flows{if=\"%s\",dscp=\"%u\"} %llu\n",
                      ifn, (unsigned)db[i].dscp, db[i].pkts);
        }

        free(aggs); free(db);
    }
}

/* tiny HTTP server */
static int serve(uint16_t port)
{
    int s = socket(AF_INET, SOCK_STREAM, 0);
    if (s<0){ perror("socket"); return 1; }
    int one=1; setsockopt(s, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    struct sockaddr_in addr = { .sin_family=AF_INET, .sin_port=htons(port), .sin_addr={ htonl(INADDR_ANY) } };
    if (bind(s, (struct sockaddr*)&addr, sizeof(addr))<0){ perror("bind"); return 1; }
    if (listen(s, 8)<0){ perror("listen"); return 1; }
    fprintf(stderr, "Exporter listening on :%u\n", port);

    while (!exiting){
        int c = accept(s, NULL, NULL);
        if (c<0){ if (errno==EINTR) continue; perror("accept"); break; }
        char req[1024]; int n = read(c, req, sizeof(req)-1);
        if (n<=0){ close(c); continue; }
        req[n]=0;

        if (strncmp(req, "GET /metrics", 12)==0){
            struct sbuf body; sb_init(&body);
            scrape_build_metrics(&body);
            char hdr[256];
            int m = snprintf(hdr, sizeof(hdr),
                "HTTP/1.1 200 OK\r\nContent-Type: text/plain; version=0.0.4\r\nContent-Length: %zu\r\nConnection: close\r\n\r\n",
                body.len);
            (void)write_full(c, hdr, (size_t)m);
            (void)write_full(c, body.data, body.len);
            free(body.data);
        } else if (strncmp(req, "GET /flows", 10)==0) {
            struct sbuf body; sb_init(&body);
            int fd_flow = bpf_obj_get("/sys/fs/bpf/netmon/flow_lru");
            if (fd_flow >= 0) {
                struct flow_key_v4 k = {}, kn = {};
                struct nm_flow_stats st = {};
                struct flow_row *rows = NULL; size_t nr=0, cap=0;
                int rc = bpf_map_get_next_key(fd_flow, NULL, &kn);
                while (rc == 0) {
                    if (bpf_map_lookup_elem(fd_flow, &kn, &st) == 0) {
                        if (nr == cap) { size_t newcap = cap?cap*2:256; struct flow_row* tmp = realloc(rows, newcap*sizeof(*rows)); if(!tmp){break;} rows=tmp; cap=newcap; }
                        rows[nr].k = kn; rows[nr].st = st; nr++;
                    }
                    k = kn; rc = bpf_map_get_next_key(fd_flow, &k, &kn);
                }
                if (nr) {
                    qsort(rows, nr, sizeof(*rows), cmp_rows);
                    size_t top = nr < 50 ? nr : 50;
                    sb_puts(&body, "src:port -> dst:port proto if dscp rx_pkts bad_csum bad_len ttl_bad frags tcp_rtx\n");
                    for (size_t i=0;i<top;i++){
                        char s[32], d[32], ifn[IF_NAMESIZE];
                        struct in_addr sa={.s_addr=rows[i].k.saddr}, da={.s_addr=rows[i].k.daddr};
                        strncpy(s, inet_ntoa(sa), sizeof(s)); s[sizeof(s)-1]=0;
                        strncpy(d, inet_ntoa(da), sizeof(d)); d[sizeof(d)-1]=0;
                        ifname(rows[i].k.ifindex, ifn);
                        sb_printf(&body, "%s:%u -> %s:%u  %u  %s  %u  %llu %llu %llu %llu %llu\n",
                                  s, ntohs(rows[i].k.sport), d, ntohs(rows[i].k.dport),
                                  rows[i].k.proto, ifn, rows[i].k.dscp,
                                  (unsigned long long)rows[i].st.rx_pkts,
                                  (unsigned long long)rows[i].st.bad_ip_csum,
                                  (unsigned long long)rows[i].st.bad_len,
                                  (unsigned long long)rows[i].st.ttl_bad,
                                  (unsigned long long)rows[i].st.frags,
                                  (unsigned long long)rows[i].st.tcp_retrans);
                    }
                    free(rows);
                } else {
                    sb_puts(&body, "no flows\n");
                }
            } else {
                sb_puts(&body, "flow_lru map not found\n");
            }
            char hdr[256];
            int m = snprintf(hdr, sizeof(hdr),
                "HTTP/1.1 200 OK\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: %zu\r\nConnection: close\r\n\r\n",
                body.len);
            (void)write_full(c, hdr, (size_t)m);
            (void)write_full(c, body.data, body.len);
            free(body.data);
        } else if (strncmp(req, "GET /healthz", 12)==0) {
            const char* ok="HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok";
            (void)write_full(c, ok, strlen(ok));
        } else {
            const char* notfound="HTTP/1.1 404 Not Found\r\nContent-Length:0\r\nConnection: close\r\n\r\n";
            (void)write_full(c, notfound, strlen(notfound));
        }
        close(c);
    }
    close(s);
    return 0;
}

int main(int argc, char** argv)
{
    signal(SIGINT, on_sigint);
    signal(SIGTERM, on_sigint);

    uint16_t port = 9108;
    if (argc==3 && strcmp(argv[1], "--port")==0) port = (uint16_t)atoi(argv[2]);

    return serve(port);
}
