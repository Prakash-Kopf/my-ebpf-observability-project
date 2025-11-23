#include <stdio.h>
#include <unistd.h>
#include <sys/stat.h>
#include <errno.h>
#include <bpf/libbpf.h>
#include <bpf/bpf.h>
#include "bpf/tcp_retrans.skel.h"

int main(void) {
  const char *map_pin   = "/sys/fs/bpf/inflight/tcp_retx";
  const char *link_pin  = "/sys/fs/bpf/inflight/links/tcp_retx";

  libbpf_set_strict_mode(LIBBPF_STRICT_ALL);
  mkdir("/sys/fs/bpf/inflight", 0700);
  mkdir("/sys/fs/bpf/inflight/links", 0700);

  /* If link already pinned, we’re done */
  int lfd = bpf_obj_get(link_pin);
  if (lfd >= 0) { close(lfd); return 0; }

  /* Open (not loaded yet) */
  struct tcp_retrans_bpf *sk = tcp_retrans_bpf__open();
  if (!sk) { fprintf(stderr, "open failed\n"); return 1; }

  /* Reuse pinned PERCPU map so values persist across restarts */
  int pfd = bpf_obj_get(map_pin);
  if (pfd >= 0) {
    if (bpf_map__reuse_fd(sk->maps.tcp_retx, pfd)) {
      fprintf(stderr, "reuse_fd(tcp_retx) failed\n");
      return 1;
    }
  }

  if (tcp_retrans_bpf__load(sk)) { fprintf(stderr, "load failed\n"); return 1; }

  sk->links.tp_tcp_retx = bpf_program__attach(sk->progs.tp_tcp_retx);
  if (!sk->links.tp_tcp_retx) { fprintf(stderr, "attach failed\n"); return 1; }

  /* Make pinning idempotent */
  unlink(link_pin); /* ignore ENOENT */
  if (bpf_link__pin(sk->links.tp_tcp_retx, link_pin)) {
    /* If someone else pinned in the meantime, accept success */
    int tmp = bpf_obj_get(link_pin);
    if (tmp >= 0) { close(tmp); tcp_retrans_bpf__destroy(sk); return 0; }
    fprintf(stderr, "link pin failed\n");
    return 1;
  }

  tcp_retrans_bpf__destroy(sk);
  return 0;
}
