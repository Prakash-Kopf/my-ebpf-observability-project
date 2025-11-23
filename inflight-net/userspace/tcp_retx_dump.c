#include <stdio.h>
#include <unistd.h>
#include <signal.h>
#include <errno.h>
#include <bpf/libbpf.h>
#include <bpf/bpf.h>
#include "bpf/tcp_retrans.skel.h"

static volatile sig_atomic_t stop;
static void on_sig(int s){ (void)s; stop=1; }

int main(void){
  struct tcp_retrans_bpf *skel=NULL; int map_fd=-1;

  libbpf_set_strict_mode(LIBBPF_STRICT_ALL);
  signal(SIGINT,on_sig); signal(SIGTERM,on_sig);

  skel = tcp_retrans_bpf__open_and_load();
  if(!skel){ fprintf(stderr,"open_and_load failed\n"); return 1; }

  skel->links.tp_tcp_retx = bpf_program__attach(skel->progs.tp_tcp_retx);
  if(!skel->links.tp_tcp_retx){
    fprintf(stderr,"attach failed: %d\n", -errno);
    tcp_retrans_bpf__destroy(skel); return 1;
  }

  map_fd = bpf_map__fd(skel->maps.tcp_retx);
  if(map_fd < 0){ fprintf(stderr,"map fd invalid\n"); tcp_retrans_bpf__destroy(skel); return 1; }

  printf("Attached. Total TCP retrans events (Ctrl-C to exit):\n");
  while(!stop){
    __u32 k=0; __u64 v=0;
    if (bpf_map_lookup_elem(map_fd,&k,&v)==0)
      printf("retrans_total = %llu\n",(unsigned long long)v);
    fflush(stdout);
    sleep(2);
  }

  /* avoid teardown racing with signal handler */
  signal(SIGINT,SIG_IGN); signal(SIGTERM,SIG_IGN);

  if (skel) tcp_retrans_bpf__destroy(skel);
  return 0;
}
