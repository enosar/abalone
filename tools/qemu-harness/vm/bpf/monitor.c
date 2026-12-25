#include <bpf/libbpf.h>
#include <bpf/bpf.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>

struct ioevent {
    unsigned int kind;
    unsigned int flags;
    long long pid;
    unsigned long long arg;
    char comm[16];
    char path[128];
};

struct state {
    FILE *out;
    unsigned long counts[8];
};

static int on_event(void *ctx, void *data, size_t size) {
    struct state *st = (struct state *)ctx;
    if (size < sizeof(struct ioevent))
        return 0;
    struct ioevent *e = (struct ioevent *)data;
    if (e->kind < 8)
        st->counts[e->kind]++;
    if (st->out && e->kind >= 1 && e->kind <= 4) {
        fprintf(st->out, "E\t%u\t%u\t%s\t%s\n", e->kind, e->flags, e->path, e->comm);
    }
    return 0;
}

static void drain(struct ring_buffer *rb) {
    while (ring_buffer__poll(rb, 0) > 0) {}
}

int main(int argc, char **argv) {
    if (argc < 3) {
        fprintf(stderr, "usage: %s <bpf.o> <outdir>\n", argv[0]);
        return 2;
    }
    const char *obj_path = argv[1];
    const char *outdir = argv[2];
    setvbuf(stdout, NULL, _IOLBF, 0);
    setvbuf(stderr, NULL, _IOLBF, 0);

    struct bpf_object *obj = bpf_object__open_file(obj_path, NULL);
    if (!obj) {
        fprintf(stderr, "bpf_monitor: open failed: %s\n", strerror(errno));
        return 1;
    }
    int err = bpf_object__load(obj);
    if (err) {
        fprintf(stderr, "bpf_monitor: load failed: %s (%d)\n", strerror(-err), err);
        return 1;
    }
    struct bpf_program *prog = bpf_object__find_program_by_name(obj, "trace_sys_enter");
    if (!prog) {
        fprintf(stderr, "bpf_monitor: trace_sys_enter program missing\n");
        return 1;
    }
    struct bpf_map *evmap = bpf_object__find_map_by_name(obj, "events");
    struct bpf_map *igmap = bpf_object__find_map_by_name(obj, "ignore_pid");
    if (!evmap || !igmap) {
        fprintf(stderr, "bpf_monitor: maps missing\n");
        return 1;
    }
    unsigned int key = 0;
    unsigned long long self = (unsigned long long)getpid();
    if (bpf_map_update_elem(bpf_map__fd(igmap), &key, &self, BPF_ANY)) {
        fprintf(stderr, "bpf_monitor: ignore_pid update failed: %s\n", strerror(errno));
        return 1;
    }
    struct bpf_link *link = bpf_program__attach_tracepoint(prog, "raw_syscalls", "sys_enter");
    if (!link) {
        long e = libbpf_get_error(prog);
        fprintf(stderr, "bpf_monitor: attach failed: %s (%ld)\n", strerror(errno), e);
        return 1;
    }
    struct state st;
    memset(&st, 0, sizeof(st));
    struct ring_buffer *rb = ring_buffer__new(bpf_map__fd(evmap), on_event, &st, NULL);
    if (!rb) {
        fprintf(stderr, "bpf_monitor: ringbuf new failed: %s\n", strerror(errno));
        return 1;
    }
    printf("READY\n");
    fflush(stdout);

    char line[512];
    char current[256];
    while (fgets(line, sizeof(line), stdin)) {
        if (strncmp(line, "START ", 6) == 0) {
            char name[256];
            sscanf(line + 6, "%255s", name);
            /* discard any inter-command events */
            drain(rb);
            snprintf(current, sizeof(current), "%s/%s.tsv", outdir, name);
            st.out = fopen(current, "w");
            memset(&st.counts, 0, sizeof(st.counts));
            if (!st.out) {
                fprintf(stderr, "bpf_monitor: open %s failed: %s\n", current, strerror(errno));
                printf("ERR\n");
                fflush(stdout);
                return 1;
            }
            printf("OK\n");
            fflush(stdout);
        } else if (strncmp(line, "END", 3) == 0) {
            drain(rb);
            if (st.out) {
                for (int k = 1; k < 8; k++)
                    fprintf(st.out, "C\t%d\t%lu\n", k, st.counts[k]);
                fclose(st.out);
                st.out = NULL;
            }
            printf("DONE\n");
            fflush(stdout);
        } else if (strncmp(line, "QUIT", 4) == 0) {
            break;
        }
    }
    if (st.out) fclose(st.out);
    if (link) bpf_link__destroy(link);
    ring_buffer__free(rb);
    bpf_object__close(obj);
    return 0;
}
