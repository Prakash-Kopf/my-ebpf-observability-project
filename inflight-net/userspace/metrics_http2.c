#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <signal.h>
#include <errno.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <fcntl.h>
#include <sys/stat.h>

#include <bpf/libbpf.h>
#include <bpf/bpf.h>
#include "bpf/tcp_retrans.skel.h"
#include "bpf/kfree_reason.skel.h"

/* ---------------- Common ---------------- */
static volatile sig_atomic_t stop;
static void on_sig(int s){ (void)s; stop=1; }
static void ensure_dirs(void){ (void)mkdir("/sys/fs/bpf/inflight",0700); }

/* ---------------- Flow map types ---------------- */
struct flow_key {
  __u32 saddr, daddr;
  __u16 sport, dport;
  __u8  proto;
} __attribute__((packed));
struct flow_val {
  __u64 ttl_bad, len_bad, ip_csum_bad;
};

/* ---------------- Map finders ---------------- */
static int find_tc_map_fd(void){
  /* Prefer pinned paths (try plural, then singular) */
  int fd = bpf_obj_get("/sys/fs/bpf/inflight/tc_ingress_stats");
  if (fd >= 0) return fd;
  fd = bpf_obj_get("/sys/fs/bpf/inflight/tc_ingress_stat");
  if (fd >= 0) return fd;

  /* Fallback: bpftool name match handles both spellings */
  FILE* p = popen("/usr/sbin/bpftool map show | awk '/tc_ingress_stat/ || /tc_ingress_stats/ {print $1}' | sed 's/id://;q'", "r");
  if(!p) return -1;
  int id=-1; if (fscanf(p, "%d", &id) != 1) id=-1; pclose(p);
  return id < 0 ? -1 : bpf_map_get_fd_by_id(id);
}

static int find_flow_map_fd(void){
  /* prefer pinned path if you ever pin it later */
  int fd = bpf_obj_get("/sys/fs/bpf/inflight/flow_errs");
  if (fd >= 0) return fd;
  FILE* p = popen("/usr/sbin/bpftool map show | awk '/flow_errs/ {print $1}' | sed 's/id://;q'", "r");
  if(!p) return -1;
  int id=-1; if (fscanf(p,"%d",&id)!=1) id=-1; pclose(p);
  return id < 0 ? -1 : bpf_map_get_fd_by_id(id);
}

static int find_reason_map_fd(void){
  int fd = bpf_obj_get("/sys/fs/bpf/inflight/drops_by_reason");
  if (fd >= 0) return fd;
  /* fallback: best-effort scan */
  FILE* p = popen("/usr/sbin/bpftool map show | awk '/drops_by_reason/ {print $1}' | sed 's/id://;q'", "r");
  if (!p) return -1;
  int id=-1; if (fscanf(p,"%d",&id)!=1) id=-1; pclose(p);
  return id < 0 ? -1 : bpf_map_get_fd_by_id(id);
}

/* ---------------- Human helpers ---------------- */
static void ip4_to_str(__u32 ip, char *buf, size_t n){
  struct in_addr a = {.s_addr = ip};
  inet_ntop(AF_INET, &a, buf, n);
}
static const char* reason_name(unsigned r){
  switch (r) {
    case 255: return "unknown";
    default:  return "other";
  }
}

/* ---------------- Metrics guts ---------------- */
static void read_tc_metrics(int fd_tc,
                            unsigned long long *ttl_bad,
                            unsigned long long *len_bad,
                            unsigned long long *ipcsum_bad){
  __u32 k=0; __u64 v=0;
  *ttl_bad=*len_bad=*ipcsum_bad=0;
  if (fd_tc>=0){ k=0; bpf_map_lookup_elem(fd_tc,&k,&v); *ttl_bad=v;
                 k=1; bpf_map_lookup_elem(fd_tc,&k,&v); *len_bad=v;
                 k=2; bpf_map_lookup_elem(fd_tc,&k,&v); *ipcsum_bad=v; }
}

/* ---------------- HTTP writers ---------------- */
static void write_http(int c, const char *ctype, const char *body, size_t blen){
  char hdr[256];
  int off = snprintf(hdr,sizeof(hdr),
    "HTTP/1.1 200 OK\r\n"
    "Content-Type: %s\r\n"
    "Content-Length: %zu\r\n"
    "Connection: close\r\n\r\n", ctype, blen);
  send(c,hdr,off,0); if (blen) send(c,body,blen,0);
}

/* /metrics */
static void handle_metrics(int c,
                           int fd_retx,   /* PERCPU_ARRAY key 0 */
                           int fd_tc,
                           int fd_reason){
  /* sum tcp_retrans (PERCPU) */
  unsigned long long retrans=0;
  {
    __u32 k = 0;
    int n = libbpf_num_possible_cpus();
    if (n < 1) n = 1;
    size_t bytes = (size_t)n * sizeof(__u64);
    __u64 *vals = (__u64*)malloc(bytes);
    if (vals) {
      memset(vals, 0, bytes);
      if (fd_retx >= 0 && bpf_map_lookup_elem(fd_retx, &k, vals) == 0) {
        for (int i = 0; i < n; i++) retrans += vals[i];
      }
      free(vals);
    }
  }

  unsigned long long ttl=0,len=0,ipcs=0;
  read_tc_metrics(fd_tc,&ttl,&len,&ipcs);

  /* a single example reason (unknown=255) to keep Prom format compact */
  unsigned long long reason255 = 0;
  if (fd_reason >= 0){
    /* reasons map is typically PERCPU array[256] or array[256].
       Read key=255 and sum per-cpu if needed. */
    __u32 k=255;
    /* Try reading into a single u64 first; if that fails, assume percpu. */
    __u64 v=0;
    if (bpf_map_lookup_elem(fd_reason,&k,&v)==0){
      reason255 = v;
    } else {
      int n = libbpf_num_possible_cpus();
      if (n < 1) n = 1;
      size_t bytes = (size_t)n * sizeof(__u64);
      __u64 *vals = (__u64*)malloc(bytes);
      if (vals){
        memset(vals,0,bytes);
        if (bpf_map_lookup_elem(fd_reason,&k,vals)==0){
          for (int i=0;i<n;i++) reason255 += vals[i];
        }
        free(vals);
      }
    }
  }

  char body[1024];
  int off=0;
  off += snprintf(body+off,sizeof(body)-off,
    "# HELP inflight_tcp_retrans_total Total TCP retransmit events.\n"
    "# TYPE inflight_tcp_retrans_total counter\n"
    "inflight_tcp_retrans_total %llu\n", retrans);
  off += snprintf(body+off,sizeof(body)-off,
    "# HELP inflight_tc_ttl_bad_total IPv4 TTL <=1 at TC ingress.\n"
    "# TYPE inflight_tc_ttl_bad_total counter\n"
    "inflight_tc_ttl_bad_total %llu\n", ttl);
  off += snprintf(body+off,sizeof(body)-off,
    "# HELP inflight_tc_len_bad_total IPv4 header length > total length.\n"
    "# TYPE inflight_tc_len_bad_total counter\n"
    "inflight_tc_len_bad_total %llu\n", len);
  off += snprintf(body+off,sizeof(body)-off,
    "# HELP inflight_tc_ip_csum_bad_total IPv4 header checksum mismatches.\n"
    "# TYPE inflight_tc_ip_csum_bad_total counter\n"
    "inflight_tc_ip_csum_bad_total %llu\n", ipcs);
  off += snprintf(body+off,sizeof(body)-off,
    "# HELP inflight_drop_reason_total Kernel skb drop counts by reason.\n"
    "# TYPE inflight_drop_reason_total counter\n"
    "inflight_drop_reason_total{reason=\"255\"} %llu\n", reason255);

  write_http(c,"text/plain; version=0.0.4; charset=utf-8", body, off);
}

/* /flows (plain text) */
static void handle_flows(int c, int fd_flow){
  char line[256];
  /* header */
  int off=0;
  off += snprintf(line+off,sizeof(line)-off,"# inflight per-flow error counters\n");
  send(c, "HTTP/1.1 200 OK\r\n"
          "Content-Type: text/plain; charset=utf-8\r\n"
          "Connection: close\r\n\r\n", 93, 0);
  send(c,line,off,0);

  if (fd_flow < 0){
    const char* msg="(flow map not found)\n";
    send(c,msg,strlen(msg),0); return;
  }

  struct flow_key k = {0}, next = {0};
  struct flow_val v = {0};
  int any=0;

  /* Iterate LRU hash using get_next_key */
  while (bpf_map_get_next_key(fd_flow, &k, &next) == 0){
    if (bpf_map_lookup_elem(fd_flow, &next, &v) == 0){
      if (v.ttl_bad || v.len_bad || v.ip_csum_bad){
        char s[INET_ADDRSTRLEN], d[INET_ADDRSTRLEN];
        ip4_to_str(next.saddr, s, sizeof(s));
        ip4_to_str(next.daddr, d, sizeof(d));
        char buf[256];
        int n = snprintf(buf,sizeof(buf),
          "%s:%u -> %s:%u proto=%u  ttl_bad=%llu len_bad=%llu ip_csum_bad=%llu\n",
          s, ntohs(next.sport), d, ntohs(next.dport), next.proto,
          (unsigned long long)v.ttl_bad,
          (unsigned long long)v.len_bad,
          (unsigned long long)v.ip_csum_bad);
        send(c,buf,n,0);
        any=1;
      }
    }
    k = next; /* advance */
  }
  if (!any){
    const char* msg="(no non-zero entries)\n";
    send(c,msg,strlen(msg),0);
  }
}

/* /reasons (plain text) */
static void handle_reasons(int c, int fd_reason){
  send(c, "HTTP/1.1 200 OK\r\n"
          "Content-Type: text/plain; charset=utf-8\r\n"
          "Connection: close\r\n\r\n", 93, 0);

  if (fd_reason < 0){
    const char* msg="# inflight drop reasons (map not found)\n";
    send(c,msg,strlen(msg),0); return;
  }

  const char* hdr="# inflight drop reasons (code name value)\n";
  send(c,hdr,strlen(hdr),0);

  /* print only non-zero reasons we know (show 255 at least) */
  for (unsigned r=0; r<256; r++){
    __u64 v=0;
    if (bpf_map_lookup_elem(fd_reason,&r,&v)==0 && v>0){
      char row[128];
      int n = snprintf(row,sizeof(row),"%u %s %llu\n", r, reason_name(r),
                       (unsigned long long)v);
      send(c,row,n,0);
    }
  }
}

/* ---------------- main ---------------- */
int main(void){
  libbpf_set_strict_mode(LIBBPF_STRICT_ALL);
  ensure_dirs();
  signal(SIGINT,on_sig); signal(SIGTERM,on_sig);

  /* Attach tcp_retrans tracepoint (reuse pinned map if present, then pin) */
  int fd_retx = -1;
  {
    struct tcp_retrans_bpf *rtx = tcp_retrans_bpf__open();
    if (!rtx){ fprintf(stderr,"tcp_retrans open failed\n"); return 1; }
    int pfd = bpf_obj_get("/sys/fs/bpf/inflight/tcp_retx");
    if (pfd >= 0 && bpf_map__reuse_fd(rtx->maps.tcp_retx, pfd)){
      fprintf(stderr,"reuse_fd(tcp_retx) failed\n"); return 1;
    }
    if (tcp_retrans_bpf__load(rtx)){ fprintf(stderr,"tcp_retrans load failed\n"); return 1; }
    rtx->links.tp_tcp_retx = bpf_program__attach(rtx->progs.tp_tcp_retx);
    if (!rtx->links.tp_tcp_retx){ fprintf(stderr,"tcp_retrans attach failed\n"); return 1; }
    int mfd = bpf_map__fd(rtx->maps.tcp_retx);
    if (mfd >= 0) (void)bpf_obj_pin(mfd,"/sys/fs/bpf/inflight/tcp_retx");
    fd_retx = mfd; /* for /metrics */
  }

  /* Try to attach kfree_skb_reason; if kernel lacks it, we’ll still serve /reasons via pinned map */
  (void)kfree_reason_bpf__open_and_load(); /* optional best effort */

  int fd_tc      = find_tc_map_fd();
  int fd_reason  = find_reason_map_fd();
  int fd_flow    = find_flow_map_fd();

  /* HTTP listen on :9105 (same port) */
  int s = socket(AF_INET, SOCK_STREAM, 0);
  if (s < 0){ perror("socket"); return 1; }
  int one = 1; setsockopt(s, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
  struct sockaddr_in a = {.sin_family=AF_INET,.sin_addr.s_addr=htonl(INADDR_ANY),.sin_port=htons(9105)};
  if (bind(s,(struct sockaddr*)&a,sizeof(a)) < 0){ perror("bind"); return 1; }
  if (listen(s,16) < 0){ perror("listen"); return 1; }

  fprintf(stderr,"Serving metrics+flows+reasons on http://0.0.0.0:9105/{metrics,flows,reasons}\n");

  while(!stop){
    int c = accept(s,NULL,NULL);
    if (c < 0){ if (errno==EINTR) break; continue; }
    char req[256]={0};
    recv(c,req,sizeof(req)-1,0);

    if (!strncmp(req,"GET /metrics",12)){
      handle_metrics(c, fd_retx, fd_tc, fd_reason);
    } else if (!strncmp(req,"GET /flows",10)){
      handle_flows(c, fd_flow);
    } else if (!strncmp(req,"GET /reasons",12)){
      handle_reasons(c, fd_reason);
    } else {
      const char* notfound="HTTP/1.1 404 Not Found\r\nConnection: close\r\n\r\n";
      send(c,notfound,strlen(notfound),0);
    }
    close(c);
  }
  close(s);
  return 0;
}
