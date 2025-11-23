#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <signal.h>
#include <errno.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <bpf/bpf.h>

static const char* reason_name(unsigned r){
  switch (r) {
    case 255: return "unknown";
    default:  return "other";
  }
}

static volatile sig_atomic_t stop;
static void on_sig(int s){ (void)s; stop=1; }

static int reason_map_fd(void){
  /* Try pinned map first */
  int fd = bpf_obj_get("/sys/fs/bpf/inflight/drops_by_reason");
  if (fd >= 0) return fd;

  /* Fallback: call bpftool with absolute path (systemd PATH may lack /usr/sbin) */
  FILE* p = popen("/usr/sbin/bpftool map show | awk '/drops_by_reason/ {print $1}' | sed 's/id://;q'", "r");
  if(!p) return -1;
  int id=-1; if (fscanf(p,"%d",&id)!=1) id=-1; pclose(p);
  return id < 0 ? -1 : bpf_map_get_fd_by_id(id);
}

int main(void){
  signal(SIGINT,on_sig); signal(SIGTERM,on_sig);

  int fd = reason_map_fd();
  if (fd < 0){ fprintf(stderr,"drops_by_reason map not found\n"); return 1; }

  int srv = socket(AF_INET, SOCK_STREAM, 0);
  if (srv<0){ perror("socket"); return 1; }
  int opt=1; setsockopt(srv,SOL_SOCKET,SO_REUSEADDR,&opt,sizeof(opt));
  struct sockaddr_in a = { .sin_family=AF_INET, .sin_port=htons(9108), .sin_addr.s_addr=htonl(INADDR_ANY) };
  if (bind(srv,(struct sockaddr*)&a,sizeof(a))<0){ perror("bind"); return 1; }
  if (listen(srv,16)<0){ perror("listen"); return 1; }
  fprintf(stderr,"Serving reasons on http://0.0.0.0:9108/reasons (Ctrl-C to stop)\n");

  while(!stop){
    int c = accept(srv,NULL,NULL);
    if (c<0){ if(errno==EINTR) break; perror("accept"); continue; }

    char req[256]={0}; ssize_t n=read(c,req,sizeof(req)-1);
    if (n<=0){ close(c); continue; }
    if (strncmp(req,"GET /reasons",12)!=0){
      const char* nf="HTTP/1.1 404 Not Found\r\nContent-Length:0\r\nConnection: close\r\n\r\n";
      write(c,nf,strlen(nf)); close(c); continue;
    }

    char body[8192]; size_t off=0;
    off += snprintf(body+off,sizeof(body)-off,"# inflight drop reasons (code name value)\n");
    for (unsigned i=0;i<256;i++){
      __u32 k=i; __u64 v=0;
      if (bpf_map_lookup_elem(fd, &k, &v)==0 && v>0) {
        off += snprintf(body+off,sizeof(body)-off,"%u %s %llu\n", i, reason_name(i), (unsigned long long)v);
        if (off > sizeof(body)-128) break;
      }
    }
    if (off==0) off += snprintf(body+off,sizeof(body)-off,"(no non-zero entries)\n");

    char hdr[256];
    int hlen = snprintf(hdr,sizeof(hdr),
      "HTTP/1.1 200 OK\r\nContent-Type: text/plain; charset=utf-8\r\n"
      "Content-Length: %zu\r\nConnection: close\r\n\r\n", off);
    write(c,hdr,hlen); write(c,body,off); close(c);
  }
  close(srv); return 0;
}
