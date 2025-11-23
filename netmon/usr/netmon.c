// usr/netmon.c  (portable libbpf version: match programs by section name)
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <sys/types.h>
#include <unistd.h>
#include <net/if.h>

#include <bpf/bpf.h>
#include <bpf/libbpf.h>

/* -------- Config (env-overridable) -------- */
static const char *ENV_IFACE     = "NETMON_IFACE";
static const char *ENV_PIN_BASE  = "NETMON_PIN_BASE";
static const char *ENV_TC_OBJ    = "NETMON_TC_OBJ";
static const char *ENV_TP_OBJ    = "NETMON_TP_OBJ";

static const char *DEF_IFACE     = "eth0";
static const char *DEF_PIN_BASE  = "/sys/fs/bpf/netmon";
static const char *DEF_TC_OBJ    = "bpf/netmon.bpf.o";
static const char *DEF_TP_OBJ    = "bpf/tp.bpf.o";

/* bpffs magic (linux/magic.h): */
#ifndef BPF_FS_MAGIC
#define BPF_FS_MAGIC 0xCAFE4A11
#endif

/* -------- Logging / exit helpers -------- */
static volatile sig_atomic_t g_stop = 0;

static void die(const char *fmt, ...) __attribute__((format(printf,1,2)));
static void die(const char *fmt, ...)
{
    va_list ap; va_start(ap, fmt);
    vfprintf(stderr, fmt, ap);
    va_end(ap);
    if (fmt[0] && fmt[strlen(fmt)-1] != '\n') fprintf(stderr, "\n");
    exit(EXIT_FAILURE);
}
static void warnx(const char *fmt, ...) __attribute__((format(printf,1,2)));
static void warnx(const char *fmt, ...)
{
    va_list ap; va_start(ap, fmt);
    vfprintf(stderr, fmt, ap);
    va_end(ap);
    if (fmt[0] && fmt[strlen(fmt)-1] != '\n') fprintf(stderr, "\n");
}

/* -------- Filesystem helpers -------- */
static void ensure_bpffs(void)
{
    struct statfs s = {0};
    if (statfs("/sys/fs/bpf", &s) == 0 && (unsigned long)s.f_type == (unsigned long)BPF_FS_MAGIC)
        return;

    if (mount("bpf", "/sys/fs/bpf", "bpf", 0, NULL) < 0) {
        if (errno == EBUSY) return; /* already mounted */
        die("mount bpffs at /sys/fs/bpf failed: %s", strerror(errno));
    }
}

static void ensure_dir(const char *path, mode_t mode)
{
    struct stat st;
    if (stat(path, &st) == 0) {
        if (!S_ISDIR(st.st_mode)) die("pin base exists but is not a dir: %s", path);
        return;
    }
    if (mkdir(path, mode) < 0 && errno != EEXIST)
        die("mkdir %s failed: %s", path, strerror(errno));
}

static int pin_or_ignore_exists(struct bpf_map *m, const char *pin_path)
{
    int err = bpf_map__pin(m, pin_path);
    if (err && errno == EEXIST) return 0;
    return err;
}

/* -------- TC attach (libbpf tc api) -------- */
static void attach_tc_ingress(struct bpf_object *obj, const char *ifname)
{
    int ifindex = if_nametoindex(ifname);
    if (ifindex <= 0) die("if_nametoindex(%s) failed", ifname);

    struct bpf_program *tc_prog = NULL;
    struct bpf_program *p;
    bpf_object__for_each_program(p, obj) {
        if (bpf_program__type(p) == BPF_PROG_TYPE_SCHED_CLS) {
            tc_prog = p;
            break;
        }
    }
    if (!tc_prog) die("no SCHED_CLS (tc) program found in TC object");

    if (bpf_object__load(obj))
        die("bpf_object__load(TC) failed: %s", strerror(errno));

    int prog_fd = bpf_program__fd(tc_prog);
    if (prog_fd < 0) die("bpf_program__fd(tc_prog) failed");

    struct bpf_tc_hook hook = {0};
    hook.sz = sizeof(hook);
    hook.ifindex = ifindex;
    hook.attach_point = BPF_TC_INGRESS;

    int err = bpf_tc_hook_create(&hook);
    if (err && err != -EEXIST) die("bpf_tc_hook_create: %s", strerror(-err));

    struct bpf_tc_opts opts = {0};
    opts.sz = sizeof(opts);
    opts.prog_fd = prog_fd;
    opts.flags = BPF_TC_F_REPLACE;

    err = bpf_tc_attach(&hook, &opts);
    if (err) {
        opts.flags = 0;
        err = bpf_tc_attach(&hook, &opts);
        if (err) die("bpf_tc_attach(ingress) failed: %s", strerror(-err));
    }

    warnx("TC ingress attached on %s (ifindex %d)", ifname, ifindex);
}

/* -------- Tracepoint attach (portable) -------- */
static struct bpf_program *find_prog_by_sec(struct bpf_object *obj, const char *sec)
{
    struct bpf_program *p;
    bpf_object__for_each_program(p, obj) {
        const char *s = bpf_program__section_name(p);
        if (s && strcmp(s, sec) == 0)
            return p;
    }
    return NULL;
}

static struct bpf_link *attach_tp_prog(struct bpf_object *obj, const char *sec,
                                       const char *category, const char *event)
{
    struct bpf_program *p = find_prog_by_sec(obj, sec);
    if (!p) die("tracepoint program not found: %s", sec);

    struct bpf_link *link = bpf_program__attach_tracepoint(p, category, event);
    if (!link) die("attach tracepoint %s:%s failed", category, event);
    return link;
}

/* -------- Map pin helpers for known names -------- */
static void pin_map_if_present(struct bpf_object *obj, const char *map_name, const char *pin_base)
{
    struct bpf_map *m = bpf_object__find_map_by_name(obj, map_name);
    if (!m) { warnx("map not found (ok): %s", map_name); return; }

    char path[512];
    snprintf(path, sizeof(path), "%s/%s", pin_base, map_name);
    int err = pin_or_ignore_exists(m, path);
    if (err) die("pin map %s -> %s failed: %s", map_name, path, strerror(errno));
}

/* -------- Signals -------- */
static void on_sig(int sig) { (void)sig; g_stop = 1; }

/* -------- main -------- */
int main(int argc, char **argv)
{
    const char *ifname   = getenv(ENV_IFACE)    ? getenv(ENV_IFACE)    : DEF_IFACE;
    const char *pin_base = getenv(ENV_PIN_BASE) ? getenv(ENV_PIN_BASE) : DEF_PIN_BASE;
    const char *tc_objf  = getenv(ENV_TC_OBJ)   ? getenv(ENV_TC_OBJ)   : DEF_TC_OBJ;
    const char *tp_objf  = getenv(ENV_TP_OBJ)   ? getenv(ENV_TP_OBJ)   : DEF_TP_OBJ;

    libbpf_set_strict_mode(LIBBPF_STRICT_ALL);
    libbpf_set_print(NULL); /* quiet under systemd */

    signal(SIGINT,  on_sig);
    signal(SIGTERM, on_sig);

    /* 1) bpffs + pin dir */
    ensure_bpffs();
    ensure_dir("/sys/fs/bpf", 0755);
    ensure_dir(pin_base, 0755);

    /* 2) Load TC obj and attach ingress */
    struct bpf_object *tc_obj = bpf_object__open_file(tc_objf, NULL);
    if (!tc_obj) die("open TC object %s failed: %s", tc_objf, strerror(errno));
    attach_tc_ingress(tc_obj, ifname);

    /* Pin known TC maps (best-effort if they exist) */
    pin_map_if_present(tc_obj, "flow_lru",    pin_base);
    pin_map_if_present(tc_obj, "if_pkts",     pin_base);
    pin_map_if_present(tc_obj, "drop_counts", pin_base);

    /* 3) Load TP obj once, then attach tracepoints */
    struct bpf_object *tp_obj = bpf_object__open_file(tp_objf, NULL);
    if (!tp_obj) die("open TP object %s failed: %s", tp_objf, strerror(errno));
    if (bpf_object__load(tp_obj))
        die("bpf_object__load(TP) failed: %s", strerror(errno));

    struct bpf_link *lnk_retx  = attach_tp_prog(tp_obj, "tracepoint/tcp/tcp_retransmit_skb", "tcp", "tcp_retransmit_skb");
    struct bpf_link *lnk_rst   = attach_tp_prog(tp_obj, "tracepoint/tcp/tcp_receive_reset",  "tcp", "tcp_receive_reset");
    struct bpf_link *lnk_state = attach_tp_prog(tp_obj, "tracepoint/sock/inet_sock_set_state","sock","inet_sock_set_state");
    struct bpf_link *lnk_kfree = attach_tp_prog(tp_obj, "tracepoint/skb/kfree_skb_reason",   "skb", "kfree_skb_reason");
    (void)lnk_retx; (void)lnk_rst; (void)lnk_state; (void)lnk_kfree;

    /* Pin TP maps so exporters can read them */
    pin_map_if_present(tp_obj, "tcp_retx",      pin_base);
    pin_map_if_present(tp_obj, "tcp_reset",     pin_base);
    pin_map_if_present(tp_obj, "sock_states",   pin_base);
    pin_map_if_present(tp_obj, "kfree_reasons", pin_base);

    warnx("netmon agent started: iface=%s, tc_obj=%s, tp_obj=%s, pins=%s",
          ifname, tc_objf, tp_objf, pin_base);

    /* 4) Idle until stop; links/maps stay pinned */
    while (!g_stop) sleep(1);

    warnx("netmon agent exiting");
    return 0;
}

