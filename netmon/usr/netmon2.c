#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <net/if.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/mount.h>
#include <sys/types.h>
#include <unistd.h>

#include <bpf/bpf.h>
#include <bpf/libbpf.h>

static volatile int exiting = 0;
static void on_sig(int sig){ (void)sig; exiting = 1; }

static int bump_memlock(void){
    struct rlimit rl = { RLIM_INFINITY, RLIM_INFINITY };
    return setrlimit(RLIMIT_MEMLOCK, &rl);
}

static void ensure_bpffs(void){
    struct stat st;
    if (stat("/sys/fs/bpf", &st) == -1) {
        mkdir("/sys/fs/bpf", 0700);
        mount("bpf", "/sys/fs/bpf", "bpf", 0, 0);
    }
    mkdir("/sys/fs/bpf/netmon", 0700);
}

static void set_pinpaths(struct bpf_object *obj){
    struct bpf_map *m;
    bpf_object__for_each_map(m, obj) {
        const char *n = bpf_map__name(m);
        if (!n) continue;
        if (!strcmp(n, "if_pkts"))
            bpf_map__set_pin_path(m, "/sys/fs/bpf/netmon/if_pkts");
        else if (!strcmp(n, "drop_counts"))
            bpf_map__set_pin_path(m, "/sys/fs/bpf/netmon/drop_counts");
        else if (!strcmp(n, "flow_lru"))
            bpf_map__set_pin_path(m, "/sys/fs/bpf/netmon/flow_lru");
    }
}

static int pin_maps(struct bpf_object *obj){
    struct bpf_map *m;
    bpf_object__for_each_map(m, obj) {
        const char *p = bpf_map__pin_path(m);
        if (p && bpf_map__pin(m, p) && errno != EEXIST) {
            perror("bpf_map__pin");
            return -1;
        }
    }
    return 0;
}

int main(void)
{
    int err;
    struct bpf_object *obj = NULL;
    struct bpf_link *lk_drop = NULL, *lk_rtx = NULL;

    signal(SIGINT, on_sig);
    signal(SIGTERM, on_sig);

    if ((err = bump_memlock()))
        fprintf(stderr, "warn: setrlimit memlock: %d\n", err);

    ensure_bpffs();

    obj = bpf_object__open_file("bpf/netmon.bpf.o", NULL);
    if (!obj) { perror("open bpf obj"); return 1; }

    set_pinpaths(obj);

    if ((err = bpf_object__load(obj))) {
        fprintf(stderr, "bpf_object__load: %d\n", err);
        return 1;
    }
    if (pin_maps(obj)) return 1;

    /* attach TC ingress via libbpf tc API */
    int ifindex = if_nametoindex("eth0");
    if (!ifindex) { perror("if_nametoindex eth0"); return 1; }

    struct bpf_program *p_tc = bpf_object__find_program_by_name(obj, "tc_ingress");
    if (!p_tc) { fprintf(stderr, "no program tc_ingress\n"); return 1; }
    int prog_fd = bpf_program__fd(p_tc);

    struct bpf_tc_hook hook = { .sz = sizeof(hook), .ifindex = ifindex, .attach_point = BPF_TC_INGRESS };
    if ((err = bpf_tc_hook_create(&hook)) && err != -EEXIST) {
        fprintf(stderr, "bpf_tc_hook_create: %d\n", err);
        return 1;
    }
    
    struct bpf_tc_opts opts = {
        .sz = sizeof(opts),
        .prog_fd = prog_fd,
        .priority = 1,
        .handle = 1,
        .flags = BPF_TC_F_REPLACE
    };
    err = bpf_tc_attach(&hook, &opts);
    if (err) { /* probably first time; no existing filter to REPLACE */
        opts.flags = 0;
        err = bpf_tc_attach(&hook, &opts);
    }
    if (err && err != -EEXIST) {
        fprintf(stderr, "bpf_tc_attach: %d\n", err);
        return 1;
    }
  
    fprintf(stderr, "TC ingress attached on eth0.\n");

    /* fentry attachments */
    struct bpf_program *p_drop = bpf_object__find_program_by_name(obj, "on_kfree_skb_reason");
    if (p_drop) { lk_drop = bpf_program__attach(p_drop); if (!lk_drop) perror("attach kfree_skb_reason"); else fprintf(stderr, "fentry kfree_skb_reason attached.\n"); }

    struct bpf_program *p_rtx  = bpf_object__find_program_by_name(obj, "on_tcp_retransmit_skb");
    if (p_rtx)  { lk_rtx = bpf_program__attach(p_rtx);  if (!lk_rtx)  perror("attach tcp_retransmit_skb"); else fprintf(stderr, "fentry tcp_retransmit_skb attached.\n"); }

    /* run until Ctrl-C */
    while (!exiting) pause();

    /* cleanup */
    if (lk_drop) bpf_link__destroy(lk_drop);
    if (lk_rtx)  bpf_link__destroy(lk_rtx);
    bpf_tc_detach(&hook, &opts);
    bpf_tc_hook_destroy(&hook);
    fprintf(stderr, "Detached.\n");
    return 0;
}
