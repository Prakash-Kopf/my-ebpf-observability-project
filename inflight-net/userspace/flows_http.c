#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <signal.h>
#include <errno.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <bpf/bpf.h>

struct flow_key {
  __u32 saddr, daddr;
  __u16 sport, dport;
  __u8  proto;
} __attribute__((packed));

struct flow_val { __u64 ttl_bad, len_bad, ip_csum_bad; };

static volatile sig_atomic_t stop;
static void on_sig(int s){ (void)s; stop=1; }

static int flow_map_fd(void){
  FILE* p = popen("bpftool map show | awk '/flow_errs/ {print $1}' | sed \"s/id://;q\"", "r");
  if(!p) return -1;
  int id=-1; if (fscanf(p,"%d",&id)!=1) id=-1; pclose(p);
  return id < 0 ? -1 : bpf_map_get_fd_by_id(id);
}

static void print_key(char *buf, size_t n, const struct flow_key *k){
  char s[INET_ADDRSTRLEN], d[INET_ADDRSTRLEN];
  inet_ntop(AF_INET, &k->saddr, s, sizeof(s));
  inet_ntop(AF_INET, &k->daddr, d, sizeof(d));
  if (k->proto==6 || k->proto==17)
    snprintf(buf,n,"%s:%u -> %s:%u proto=%u", s, ntohs(k->sport), d, ntohs(k->dport), k->proto);
  else
    snprintf(buf,n,"%s -> %s proto=%u", s, d, k->proto);
}

int main(void){
  signal(SIGINT,on_sig); signal(SIGTERM,on_sig);

  int fd = flow_map_fd();
  if (fd < 0){ fprintf(stderr,"flow_errs map not found\n"); return 1; }

  int srv = socket(AF_INET, SOCK_STREAM, 0);
  if (srv<0){ perror("socket"); return 1; }
  int opt=1; setsockopt(srv,SOL_SOCKET,SO_REUSEADDR,&opt,sizeof(opt));
  struct sockaddr_in a = { .sin_family=AF_INET, .sin_port=htons(9107), .sin_addr.s_addr=htonl(INADDR_ANY) };
  if (bind(srv,(struct sockaddr*)&a,sizeof(a))<0){ perror("bind"); return 1; }
  if (listen(srv,16)<0){ perror("listen"); return 1; }
  fprintf(stderr,"Serving flows on http://0.0.0.0:9107/flows (Ctrl-C to stop)\n");

  while(!stop){
    int c = accept(srv,NULL,NULL);
    if (c<0){ if(errno==EINTR) break; perror("accept"); continue; }

    char req[256]={0}; ssize_t n=read(c,req,sizeof(req)-1);
    if (n<=0){ close(c); continue; }

    if (strncmp(req,"GET /flows",10)!=0){
      const char* nf="HTTP/1.1 404 Not Found\r\nContent-Length:0\r\nConnection: close\r\n\r\n";
      write(c,nf,strlen(nf)); close(c); continue;
    }

    /* Build body */
    char body[16384]; size_t off=0;
    off += snprintf(body+off,sizeof(body)-off,"# inflight per-flow error counters\n");

    struct flow_key key = {}, next = {};
    struct flow_val val = {};
    int count=0;

    while (bpf_map_get_next_key(fd, &key, &next) == 0) {
      if (bpf_map_lookup_elem(fd, &next, &val) == 0) {
        if (val.ttl_bad || val.len_bad || val.ip_csum_bad) {
          char kb[128]; print_key(kb,sizeof(kb),&next);
          off += snprintf(body+off,sizeof(body)-off,
            "%s  ttl_bad=%llu len_bad=%llu ip_csum_bad=%llu\n",
            kb,
            (unsigned long long)val.ttl_bad,
            (unsigned long long)val.len_bad,
            (unsigned long long)val.ip_csum_bad);
          count++;
          if (off > sizeof(body)-256) break;
        }
      }
      key = next;
    }
    if (!count) off += snprintf(body+off,sizeof(body)-off,"(no non-zero entries)\n");

    char hdr[256];
    int hlen = snprintf(hdr,sizeof(hdr),
      "HTTP/1.1 200 OK\r\nContent-Type: text/plain; charset=utf-8\r\n"
      "Content-Length: %zu\r\nConnection: close\r\n\r\n", off);
    write(c,hdr,hlen); write(c,body,off); close(c);
  }

  close(srv);
  return 0;
}
