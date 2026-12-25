#define _GNU_SOURCE
#include <sys/mount.h>
#include <sys/reboot.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <unistd.h>
#include <string.h>
#include <stdlib.h>
#include <stdio.h>
#include <errno.h>

int main(void) {
    mkdir("/proc",0755); mkdir("/sys",0755); mkdir("/dev",0755);
    if (mount("proc","/proc","proc",0,NULL) && errno != EBUSY) perror("mount proc");
    if (mount("sysfs","/sys","sysfs",0,NULL) && errno != EBUSY) perror("mount sys");
    if (mount("devtmpfs","/dev","devtmpfs",0,NULL) && errno != EBUSY) perror("mount dev");
    mkdir("/sys/kernel/tracing",0755);
    if (mount("tracefs","/sys/kernel/tracing","tracefs",0,NULL) && errno != EBUSY) perror("mount tracefs");
    // The root filesystem is a read-only image; keep writable guest state in
    // disposable tmpfs mounts so no test data can persist or reach the host.
    const char *tmpfs_dirs[] = {"/tmp", "/work", "/results", "/root", "/run"};
    const mode_t tmpfs_modes[] = {01777, 01777, 01777, 0700, 0755};
    for (size_t i = 0; i < sizeof(tmpfs_dirs) / sizeof(tmpfs_dirs[0]); i++) {
        mkdir(tmpfs_dirs[i], 0755);
        if (mount("tmpfs", tmpfs_dirs[i], "tmpfs", 0, NULL) && errno != EBUSY)
            perror("mount tmpfs");
        chmod(tmpfs_dirs[i], tmpfs_modes[i]);
    }
    mkdir("/results/bpf", 0755);
    int fd = open("/dev/console", O_RDWR);
    if (fd >= 0) { dup2(fd,0); dup2(fd,1); dup2(fd,2); if (fd>2) close(fd); }
    // Load the tiny netfilter module set needed by iptables/nft probes.  The
    // kernel modules are shipped in the read-only rootfs; failures (for example
    // when a feature is built in) are non-fatal.
    const char *modules[] = {
        "/lib/modules/nfnetlink.ko",
        "/lib/modules/nf_tables.ko",
        "/lib/modules/x_tables.ko",
        "/lib/modules/nft_compat.ko",
    };
    for (size_t i = 0; i < sizeof(modules) / sizeof(modules[0]); i++) {
        int mfd = open(modules[i], O_RDONLY);
        if (mfd < 0) {
            dprintf(2, "init: open %s: %s\n", modules[i], strerror(errno));
            continue;
        }
        if (syscall(SYS_finit_module, mfd, "", 0) != 0)
            dprintf(2, "init: finit_module %s: %s\n", modules[i], strerror(errno));
        close(mfd);
    }
    symlink("/proc/self/fd","/dev/fd");
    symlink("/proc/self/fd/0","/dev/stdin");
    symlink("/proc/self/fd/1","/dev/stdout");
    symlink("/proc/self/fd/2","/dev/stderr");
    setenv("PATH","/bin",1); setenv("HOME","/root",1); setenv("LC_ALL","C",1); setenv("TMPDIR","/tmp",1);
    pid_t p = fork();
    if (p == 0) { execl("/bin/bash","bash","/init.sh",(char*)0); perror("exec bash"); _exit(127); }
    int st=0; if (p>0) waitpid(p,&st,0);
    sync();
    reboot(RB_POWER_OFF);
    return 0;
}
