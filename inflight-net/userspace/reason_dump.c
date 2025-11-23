#include <stdio.h>
#include <unistd.h>
#include <signal.h>
#include <errno.h>
#include <bpf/libbpf.h>
#include <bpf/bpf.h>
#include "bpf/kfree_reason.skel.h"

static volatile sig_atomic_t stop; static void on_sig(int s){(void)s; stop=1;}

int main(void){
  struct kfree_reason_bpf *skel=NULL; int map_fd=-1;
  libbpf_set_strict_mode(LIBBPF_STRICT_ALL);
  signal(SIGINT,on_sig); signal(SIGTERM,on_sig);

  skel = kfree_reason_bpf__open_and_load();
  if(!skel){fprintf(stderr,"open_and_load failed\n"); return 1;}

  /* Try reason tracepoint first, then fallback to kfree_skb */
  skel->links.tp_kfree_skb_reason = bpf_program__attach(skel->progs.tp_kfree_skb_reason);
  if(!skel->links.tp_kfree_skb_reason){
    fprintf(stderr,"reason TP missing, falling back to skb/kfree_skb…\n");
    skel->links.tp_kfree_skb = bpf_program__attach(skel->progs.tp_kfree_skb);
    if(!skel->links.tp_kfree_skb){
      fprintf(stderr,"fallback attach failed: %d\n",-errno);
      kfree_reason_bpf__destroy(skel); return 1;
    }
  }

  map_fd = bpf_map__fd(skel->maps.drops_by_reason);
  if(map_fd<0){fprintf(stderr,"map fd invalid\n"); kfree_reason_bpf__destroy(skel); return 1;}

  printf("Attached. Printing per-reason drop counts (Ctrl-C to exit)...\n");
  while(!stop){
    printf("\n--- drop reasons (non-zero only) ---\n");
    for(unsigned i=0;i<256;i++){ __u32 k=i; __u64 v=0;
      if(bpf_map_lookup_elem(map_fd,&k,&v)==0 && v) printf("reason[%3u] = %llu\n",i,(unsigned long long)v);
    }
    fflush(stdout); sleep(2);
  }
  kfree_reason_bpf__destroy(skel); return 0;
}
