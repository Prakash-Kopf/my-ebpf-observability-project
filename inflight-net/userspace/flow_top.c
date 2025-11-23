#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <arpa/inet.h>
#include <bpf/bpf.h>
#include <bpf/libbpf.h>
#include <unistd.h>

struct flow_key {
  __u32 saddr, daddr;
  __u16 sport, dport;
  __u8  proto;
} __attribute__((packed));

struct flow_val {
  __u64 ttl_bad, len_bad, ip_csum_bad;
};

static int find_flow_map_fd(void){
  FILE *p = popen("bpftool map show | awk '/flow_errs/ {print $1}' | sed \"s/id://;q\"", "r");
  if (!p) return -1;
  int id=-1; if (fscanf(p,"%d",&id)!=1) id=-1; pclose(p);
  if (id < 0) return -1;
  return bpf_map_get_fd_by_id(id);
}

static void print_key(const struct flow_key *k){
  char s[INET_ADDRSTRLEN], d[INET_ADDRSTRLEN];
  inet_ntop(AF_INET, &k->saddr, s, sizeof(s));
  inet_ntop(AF_INET, &k->daddr, d, sizeof(d));
  if (k->proto==6 || k->proto==17)
    printf("%s:%u -> %s:%u proto=%u", s, ntohs(k->sport), d, ntohs(k->dport), k->proto);
  else
    printf("%s -> %s proto=%u", s, d, k->proto);
}

int main(int argc, char **argv){
  int fd = find_flow_map_fd();
  if (fd < 0){ fprintf(stderr, "flow_errs map not found\n"); return 1; }

  __u32 key_sz = sizeof(struct flow_key);
  __u32 val_sz = sizeof(struct flow_val);
  struct flow_key key = {}, next = {};
  struct flow_val val = {};
  int count = 0;

  printf("flow_errs (ttl_bad / len_bad / ip_csum_bad):\n");

  // iterate all keys
  while (bpf_map_get_next_key(fd, &key, &next) == 0) {
    if (bpf_map_lookup_elem(fd, &next, &val) == 0) {
      if (val.ttl_bad || val.len_bad || val.ip_csum_bad) {
        print_key(&next);
        printf("  %llu / %llu / %llu\n",
          (unsigned long long)val.ttl_bad,
          (unsigned long long)val.len_bad,
          (unsigned long long)val.ip_csum_bad);
        count++;
      }
    }
    key = next; // advance
  }

  if (!count) printf("(no non-zero entries)\n");
  return 0;
}
