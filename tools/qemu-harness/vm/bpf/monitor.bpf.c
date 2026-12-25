#include <linux/bpf.h>
#include <linux/types.h>
#include <bpf/bpf_helpers.h>

#define MAX_PATH 128

struct ioevent {
    __u32 kind;
    __u32 flags;
    __s64 pid;
    __u64 arg;
    char comm[16];
    char path[MAX_PATH];
};

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 1 << 23);
} events SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, __u64);
} ignore_pid SEC(".maps");

struct sys_enter_ctx {
    unsigned short common_type;
    unsigned char common_flags;
    unsigned char common_preempt_count;
    int common_pid;
    long id;
    unsigned long args[6];
};

struct open_how_min {
    __u64 flags;
};

static __always_inline int is_ignored(void) {
    __u32 key = 0;
    __u64 *p = bpf_map_lookup_elem(&ignore_pid, &key);
    if (p && *p == (bpf_get_current_pid_tgid() >> 32))
        return 1;
    return 0;
}

static __always_inline void emit(__u32 kind, __u32 flags, __u64 arg, unsigned long ptr) {
    if (is_ignored())
        return;
    struct ioevent ev = {};
    ev.kind = kind;
    ev.flags = flags;
    ev.pid = bpf_get_current_pid_tgid() >> 32;
    ev.arg = arg;
    bpf_get_current_comm(&ev.comm, sizeof(ev.comm));
    if (ptr)
        bpf_probe_read_user_str(&ev.path, sizeof(ev.path), (const void *)ptr);
    /* Drop noisy runtime/library/harness paths; keep user data and /etc files. */
    if (ev.path[0] == '/' && ev.path[1] == 'n' && ev.path[2] == 'i' && ev.path[3] == 'x') return;
    if (ev.path[0] == '/' && ev.path[1] == 's' && ev.path[2] == 't' && ev.path[3] == 'r') return;
    if (ev.path[0] == '/' && ev.path[1] == 'r' && ev.path[2] == 'e' && ev.path[3] == 's') return;
    if (ev.path[0] == '/' && ev.path[1] == 'p' && ev.path[2] == 'r' && ev.path[3] == 'o') return;
    if (ev.path[0] == '/' && ev.path[1] == 's' && ev.path[2] == 'y' && ev.path[3] == 's') return;
    if (ev.path[0] == '/' && ev.path[1] == 'l' && ev.path[2] == 'i' && ev.path[3] == 'b') return;
    bpf_ringbuf_output(&events, &ev, sizeof(ev), 0);
}

/* kind: 1=open, 2=exec, 3=fs-mutate, 4=network, 5=read-syscall, 6=write-syscall */
SEC("tracepoint/raw_syscalls/sys_enter")
int trace_sys_enter(struct sys_enter_ctx *ctx) {
    unsigned long *a = ctx->args;
    switch (ctx->id) {
    case 56: /* openat */
        emit(1, (__u32)a[2], a[0], a[1]);
        break;
    case 437: { /* openat2 */
        struct open_how_min how = {};
        if (a[2])
            bpf_probe_read_user(&how, sizeof(how), (const void *)a[2]);
        emit(1, (__u32)how.flags, a[0], a[1]);
        break;
    }
    case 221: /* execve */
        emit(2, 0, 0, a[0]);
        break;
    case 281: /* execveat */
        emit(2, (__u32)a[0], 0, a[1]);
        break;
    case 35: /* unlinkat */
        emit(3, 1, a[2], a[1]);
        break;
    case 38: /* renameat */
    case 276: /* renameat2 */
        emit(3, 2, 0, a[1]);
        emit(3, 3, 0, a[3]);
        break;
    case 34: /* mkdirat */
        emit(3, 4, 0, a[1]);
        break;
    case 36: /* symlinkat */
        emit(3, 5, 0, a[2]);
        emit(3, 6, 0, a[0]);
        break;
    case 37: /* linkat */
        emit(3, 7, 0, a[1]);
        emit(3, 8, 0, a[3]);
        break;
    case 78: /* readlinkat */
        emit(1, 0, 0, a[1]);
        break;
    case 53: /* fchmodat */
        emit(3, 9, a[2], a[1]);
        break;
    case 52: /* fchmod */
        emit(3, 10, a[1], 0);
        break;
    case 45: /* truncate */
        emit(3, 11, a[1], a[0]);
        break;
    case 46: /* ftruncate */
        emit(3, 12, a[1], 0);
        break;
    case 33: /* mknodat */
        emit(3, 13, a[2], a[1]);
        break;
    case 88: /* utimensat */
        emit(3, 14, 0, a[1]);
        break;
    case 198: /* socket */
        if (a[0] == 2 || a[0] == 10)
            emit(4, 1, a[0], 0);
        break;
    case 203: { /* connect */
        unsigned short fam = 0;
        if (a[1])
            bpf_probe_read_user(&fam, sizeof(fam), (const void *)a[1]);
        if (fam == 2 || fam == 10)
            emit(4, 2, a[2], 0);
        break;
    }
    case 200: { /* bind */
        unsigned short fam = 0;
        if (a[1])
            bpf_probe_read_user(&fam, sizeof(fam), (const void *)a[1]);
        if (fam == 2 || fam == 10)
            emit(4, 3, a[2], 0);
        break;
    }
    case 63: /* read */
    case 65: /* readv */
    case 67: /* pread64 */
        emit(5, (__u32)a[0], a[2], 0);
        break;
    case 64: /* write */
    case 66: /* writev */
    case 68: /* pwrite64 */
        emit(6, (__u32)a[0], a[2], 0);
        break;
    default:
        break;
    }
    return 0;
}

char LICENSE[] SEC("license") = "GPL";
