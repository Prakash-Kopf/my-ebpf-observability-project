#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <signal.h>
#include <errno.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <bpf/libbpf.h>
#include <bpf/bpf.h>
#include "bpf/tcp_retrans.skel.h"

static volatile sig_atomic_t stop;
static void on_sig(int s){ (void)s; stop=1; }

static int find_tc_map_fd(void){
  FILE* p = popen("bpftool map show | awk '/tc_ingress_stat/ {print $1}' | sed \"s/id://;q\"", "r");
  if(!p) return -1;
  int id=-1; if (fscanf(p,"%d",&id)!=1) id=-1; pclose(p);
  if (id < 0) return -1;
  return bpf_map_get_fd_by_id(id);
}

static void read_metrics(int fd_retx, int fd_tc,
                         unsigned long long *retx,
                         unsigned long long *ttl_bad,
                         unsigned long long *len_bad,
                         unsigned long long *ipcsum_bad){
  __u32 k=0; __u64 v=0;
  *retx=*ttl_bad=*len_bad=*ipcsum_bad=0;
  if (fd_retx>=0 && bpf_map_lookup_elem(fd_retx,&k,&v)==0) *retx=v;
  if (fd_tc>=0){
    k=0; v=0; bpf_map_lookup_elem(fd_tc,&k,&v); *ttl_bad=v;
    k=1; v=0; bpf_map_lookup_elem(fd_tc,&k,&v); *len_bad=v;
    k=2; v=0; bpf_map_lookup_elem(fd_tc,&k,&v); *ipcsum_bad=v;
  }
}

int main(void){
  signal(SIGINT,on_sig); signal(SIGTERM,on_sig);
  libbpf_set_strict_mode(LIBBPF_STRICT_ALL);

  /* attach retrans tracepoint so its map updates */
  struct tcp_retrans_bpf *skel = tcp_retrans_bpf__open_and_load();
  if(!skel){ perror("open_and_load"); return 1; }
  skel->links.tp_tcp_retx = bpf_program__attach(skel->progs.tp_tcp_retx);
  if(!skel->links.tp_tcp_retx){ perror("attach"); tcp_retrans_bpf__destroy(skel); return 1; }
  int fd_retx = bpf_map__fd(skel->maps.tcp_retx);
  if(fd_retx<0){ fprintf(stderr,"tcp_retx map fd invalid\n"); tcp_retrans_bpf__destroy(skel); return 1; }

  int fd_tc = find_tc_map_fd(); /* may be -1 if tc not attached yet */

  int srv = socket(AF_INET, SOCK_STREAM, 0);
  if (srv<0){ perror("socket"); return 1; }
  int opt=1; setsockopt(srv, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));
  struct sockaddr_in a = { .sin_family=AF_INET, .sin_port=htons(9105), .sin_addr.s_addr=htonl(INADDR_ANY) };
  if (bind(srv,(struct sockaddr*)&a,sizeof(a))<0){ perror("bind"); return 1; }
  if (listen(srv,16)<0){ perror("listen"); return 1; }

  fprintf(stderr,"Serving metrics on http://0.0.0.0:9105/metrics (Ctrl-C to stop)\n");

  while(!stop){
    int c = accept(srv,NULL,NULL);
    if (c<0){ if(errno==EINTR) break; perror("accept"); continue; }

    char req[256]={0}; ssize_t n=read(c,req,sizeof(req)-1);
    if (n<=0){ close(c); continue; }
    if (strncmp(req,"GET /metrics",12)!=0){
      const char* nf="HTTP/1.1 404 Not Found\r\nContent-Length:0\r\nConnection: close\r\n\r\n";
      write(c,nf,strlen(nf)); close(c); continue;
    }

    if (fd_tc<0) fd_tc = find_tc_map_fd(); /* re-resolve if needed */

    unsigned long long retx=0,ttl=0,len=0,ipcs=0;
    read_metrics(fd_retx,fd_tc,&retx,&ttl,&len,&ipcs);

    char body[512];
    int blen = snprintf(body,sizeof(body),
      "# HELP inflight_tcp_retrans_total Total TCP retransmit events.\n"
      "# TYPE inflight_tcp_retrans_total counter\n"
      "inflight_tcp_retrans_total %llu\n"
      "# HELP inflight_tc_ttl_bad_total IPv4 TTL <=1 at TC ingress.\n"
      "# TYPE inflight_tc_ttl_bad_total counter\n"
      "inflight_tc_ttl_bad_total %llu\n"
      "# HELP inflight_tc_len_bad_total IPv4 header length > total length.\n"
      "# TYPE inflight_tc_len_bad_total counter\n"
      "inflight_tc_len_bad_total %llu\n"
      "# HELP inflight_tc_ip_csum_bad_total IPv4 header checksum mismatches.\n"
      "# TYPE inflight_tc_ip_csum_bad_total counter\n"
      "inflight_tc_ip_csum_bad_total %llu\n",
      retx, ttl, len, ipcs);

    char hdr[256];
    int hlen = snprintf(hdr,sizeof(hdr),
      "HTTP/1.1 200 OK\r\n"
      "Content-Type: text/plain; version=0.0.4; charset=utf-8\r\n"
      "Content-Length: %d\r\nConnection: close\r\n\r\n", blen);

    write(c,hdr,hlen);
    write(c,body,blen);
    close(c);
  }

  close(srv);
  tcp_retrans_bpf__destroy(skel);
  return 0;
}
