#define _GNU_SOURCE
#include <sys/mount.h>
#include <sys/reboot.h>
#include <sys/wait.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <unistd.h>
#include <stdlib.h>
#include <stdio.h>
#include <errno.h>

int main(void) {
    mkdir("/proc",0755); mkdir("/sys",0755); mkdir("/dev",0755); mkdir("/tmp",01777);
    if (mount("proc","/proc","proc",0,NULL) && errno != EBUSY) perror("mount proc");
    if (mount("sysfs","/sys","sysfs",0,NULL) && errno != EBUSY) perror("mount sys");
    if (mount("devtmpfs","/dev","devtmpfs",0,NULL) && errno != EBUSY) perror("mount dev");
    mkdir("/sys/kernel/tracing",0755);
    if (mount("tracefs","/sys/kernel/tracing","tracefs",0,NULL) && errno != EBUSY) perror("mount tracefs");
    int fd = open("/dev/console", O_RDWR);
    if (fd >= 0) { dup2(fd,0); dup2(fd,1); dup2(fd,2); if (fd>2) close(fd); }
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
