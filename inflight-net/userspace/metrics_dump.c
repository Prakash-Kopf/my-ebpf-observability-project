#include <stdio.h>
#include <unistd.h>
#include <signal.h>
#include <bpf/libbpf.h>
#include <bpf/bpf.h>
#include "bpf/tcp_retrans.skel.h"

static volatile sig_atomic_t stop;
static void on_sig(int s){ (void)s; stop=1; }

static int find_tc_map_id(void){
  FILE* p = popen("bpftool map show | awk '/tc_ingress_stat/ {print $1}' | sed \"s/id://;q\"", "r");
  if(!p) return -1;
  int id=-1; if (fscanf(p,"%d",&id)!=1) id=-1; pclose(p); return id;
}

int main(void){
  signal(SIGINT,on_sig); signal(SIGTERM,on_sig);
  libbpf_set_strict_mode(LIBBPF_STRICT_ALL);

  struct tcp_retrans_bpf *skel = tcp_retrans_bpf__open_and_load();
  if(!skel){ fprintf(stderr,"open_and_load failed\n"); return 1; }
  skel->links.tp_tcp_retx = bpf_program__attach(skel->progs.tp_tcp_retx);
  if(!skel->links.tp_tcp_retx){ fprintf(stderr,"attach failed\n"); tcp_retrans_bpf__destroy(skel); return 1; }

  int fd_retx = bpf_map__fd(skel->maps.tcp_retx);
  if(fd_retx < 0){ fprintf(stderr,"tcp_retx map fd invalid\n"); tcp_retrans_bpf__destroy(skel); return 1; }

  int fd_tc = -1;
  int tc_map_id = find_tc_map_id();
  if (tc_map_id >= 0) fd_tc = bpf_map_get_fd_by_id(tc_map_id);

  printf("Attached. Printing metrics every 2s (Ctrl-C to exit):\n");
  while(!stop){
    __u32 k=0;
    __u64 retrans=0, ttl_bad=0, len_bad=0, ip_csum_bad=0;

    if (bpf_map_lookup_elem(fd_retx,&k,&retrans)==0)
      printf("tcp_retrans_total=%llu  ", (unsigned long long)retrans);
    else
      printf("tcp_retrans_total=NA  ");

    if (fd_tc >= 0) {
      k=0; bpf_map_lookup_elem(fd_tc,&k,&ttl_bad);
      k=1; bpf_map_lookup_elem(fd_tc,&k,&len_bad);
      k=2; bpf_map_lookup_elem(fd_tc,&k,&ip_csum_bad);
      printf("tc_ttl_bad=%llu  tc_len_bad=%llu  tc_ip_csum_bad=%llu\n",
             (unsigned long long)ttl_bad,
             (unsigned long long)len_bad,
             (unsigned long long)ip_csum_bad);
    } else {
      printf("tc_ttl_bad=NA  tc_len_bad=NA  tc_ip_csum_bad=NA\n");
    }

    fflush(stdout);
    sleep(2);
  }

  signal(SIGINT,SIG_IGN); signal(SIGTERM,SIG_IGN);
  tcp_retrans_bpf__destroy(skel);
  return 0;
}
