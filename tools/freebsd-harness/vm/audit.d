/* FreeBSD 14.4 return audit. Macros/CASE_ID are expanded at image build time.
 * Open-file-description identity covers dup/fork and Capsicum SCM_RIGHTS.
 * _fdrop retires provenance only after the final reference, preventing reuse.
 */
#pragma D option quiet
#pragma D option strsize=1024
#pragma D option bufsize=8m
#pragma D option dynvarsize=16m
#pragma D option switchrate=10hz

#define IN_SCOPE (pid == $target || tracked[pid])
#define RESOLVE(P, B) ((P) == 0 || (P) == "" ? "" : (substr((P), 0, 1) == "/" ? (P) : ((B) == 0 || (B) == "" ? "" : strjoin((B), strjoin("/", (P))))))
#define AT_BASE(FD) ((int)(FD) == -100 ? cwd[pid] : this->fdpath)
#define NET_PATH(FAMILY) ((FAMILY) == 2 ? "/network/inet" : ((FAMILY) == 28 ? "/network/inet6" : ((FAMILY) == 1 ? "/network/unix" : "/network/other")))
/* FreeBSD 14.4 sys/file.h DTYPE values; unknown and vnode/FIFO never fall back. */
#define VIRTUAL_PATH(K) ((K) == 2 ? "/network/socket" : ((K) == 3 ? "/dev/pipe" : ((K) == 5 ? "/dev/kqueue" : ((K) == 13 ? "/dev/eventfd" : (((K) >= 6 && (K) <= 12) || (K) == 14 ? "/dev/kernel-object" : "")))))
#define LOOKUP_FD(N) \
    this->fd = (int)(N); \
    this->fdp = this->fd >= 0 && this->fd < 64 ? curthread->td_proc->p_fd : 0; \
    this->fdt = this->fdp != 0 ? this->fdp->fd_files : 0; \
    this->fp = this->fdt != 0 && this->fd < this->fdt->fdt_nfiles ? this->fdt->fdt_ofiles[this->fd].fde_file : 0; \
    this->identity = (uintptr_t)this->fp; \
    this->kind = this->fp != 0 ? this->fp->f_type : 0; \
    this->fdpath = this->fp == 0 ? "" : ((this->kind == 1 || this->kind == 4) ? objectpath[this->identity] : VIRTUAL_PATH(this->kind))
#define START(P, F) self->active = 1; self->path = (P); self->userpath = 0; self->flags = (F); self->name = probefunc; self->seq++; pending++
#define START_PATH(P, B, F) START("", (F)); self->userpath = (uintptr_t)(P); self->pathbase = (B)

dtrace:::BEGIN
{
    tracked[$target] = 1;
    cwd[$target] = "/";
    objectpath[0] = "";
    objectfamily[0] = 0;
}

/* The controlled launcher inherits only harness stdio. Later redirections are
 * captured by open; do not invent provenance for arbitrary inherited files. */
syscall:freebsd::entry
/pid == $target && !stdio_seeded/
{
    LOOKUP_FD(0);
    objectpath[this->identity] = this->fp != 0 ? "/dev/stdio" : "";
    LOOKUP_FD(1);
    objectpath[this->identity] = this->fp != 0 ? "/dev/stdio" : "";
    LOOKUP_FD(2);
    objectpath[this->identity] = this->fp != 0 ? "/dev/stdio" : "";
    stdio_seeded = 1;
}

proc:::create
/IN_SCOPE/
{
    this->child = args[0]->p_pid;
    tracked[this->child] = 1;
    cwd[this->child] = cwd[pid];
}

/* sys/file.h calls _fdrop after refcount_release reaches the final reference.
 * Closing the sender of SCM_RIGHTS must not discard the receiver's path. */
fbt::_fdrop:entry
{
    objectpath[(uintptr_t)arg0] = 0;
    objectfamily[(uintptr_t)arg0] = 0;
}

syscall:freebsd:chdir:entry
/IN_SCOPE/
{ self->cwdptr = arg0; self->cwdbase = cwd[pid]; self->nextcwd = ""; }

syscall:freebsd:fchdir:entry
/IN_SCOPE/
{ self->cwdptr = 0; LOOKUP_FD(arg0); self->nextcwd = this->fdpath; }

syscall:freebsd:chdir:return,
syscall:freebsd:fchdir:return
/IN_SCOPE && errno == 0/
{ cwd[pid] = self->nextcwd; }

syscall:freebsd:chdir:return,
syscall:freebsd:fchdir:return
/IN_SCOPE && errno == 0 && (self->nextcwd == 0 || self->nextcwd == "" || strlen(self->nextcwd) >= 1023)/
{ printf("ABALONE_FREEBSD\tFAULT\tunresolved-or-truncated-cwd\n"); }

syscall:freebsd:chdir:return,
syscall:freebsd:fchdir:return
/IN_SCOPE/
{ self->cwdptr = 0; self->nextcwd = 0; }

syscall:freebsd:execve:entry
/IN_SCOPE/
{ self->execpending = 1; self->execbase = cwd[pid]; self->execpath = ""; }

syscall:freebsd:fexecve:entry
/IN_SCOPE/
{ self->execpending = 2; LOOKUP_FD(arg0); self->execpath = this->fdpath; }

/* proc exec exposes exec_copyin_args' kernel filename before vmspace changes. */
proc:::exec
/IN_SCOPE && self->execpending == 1 && arg0 != 0/
{
    this->operand = stringof((char *)arg0);
    self->execpath = RESOLVE(this->operand, self->execbase);
}

proc:::exec-success
/IN_SCOPE && self->execpath != 0 && self->execpath != ""/
{
    self->seq++;
    printf("ABALONE_FREEBSD\tEXEC\t%s\t%d\t%d\t%u\t%s\n",
        CASE_ID, pid, tid, self->seq, self->execpath);
    executions++;
}

proc:::exec-success
/IN_SCOPE && (self->execpath == 0 || self->execpath == "")/
{ printf("ABALONE_FREEBSD\tFAULT\tunresolved-executable\n"); }

syscall:freebsd:execve:return,
syscall:freebsd:fexecve:return
/IN_SCOPE/
{ self->execpending = 0; self->execpath = 0; }

syscall:freebsd:open:entry
/IN_SCOPE/
{ START_PATH(arg0, cwd[pid], arg1); }

syscall:freebsd:openat:entry
/IN_SCOPE/
{ LOOKUP_FD(arg0); START_PATH(arg1, (AT_BASE(arg0)), arg2); }

syscall:freebsd:open:return,
syscall:freebsd:openat:return
/IN_SCOPE && self->active && errno == 0 && (int64_t)arg0 >= 0/
{
    LOOKUP_FD(arg0);
    /* fdescfs may return an alias of an already captured open description. */
    self->path = (this->kind == 1 || this->kind == 4) && this->fdpath != 0 && this->fdpath != "" ? this->fdpath : self->path;
    objectpath[this->identity] = this->fp != 0 ? self->path : "";
    self->badopen = this->fp == 0;
}

syscall:freebsd:open:return,
syscall:freebsd:openat:return
/IN_SCOPE && self->active && errno == 0 && (int64_t)arg0 >= 0 && self->badopen/
{ printf("ABALONE_FREEBSD\tFAULT\tunresolved-open-file-object\n"); }

/* Scoped fixture storage is tmpfs. A paired creation return proves creation
 * independently of open flags: successful O_CREAT alone remains capability. */
fbt::tmpfs_create:entry
/IN_SCOPE && self->active && (self->name == "open" || self->name == "openat")/
{
    self->creating = 1;
    self->createpath = self->path;
    creation_pending++;
}

fbt::tmpfs_create:return
/IN_SCOPE && self->creating/
{
    printf("ABALONE_FREEBSD\tTRACE\t%s\t%d\t%d\t%u\ttmpfs_create\t0\t%d\t%d\t%s\n",
        CASE_ID, pid, tid, self->seq, (int)arg1 == 0 ? 0 : -1, (int)arg1, self->createpath);
    self->seq++;
    records++;
    creation_pending--;
    self->creating = 0;
    self->createpath = 0;
}

syscall:freebsd:read:entry,
syscall:freebsd:readv:entry,
syscall:freebsd:pread:entry,
syscall:freebsd:preadv:entry,
syscall:freebsd:write:entry,
syscall:freebsd:writev:entry,
syscall:freebsd:pwrite:entry,
syscall:freebsd:pwritev:entry,
syscall:freebsd:ftruncate:entry,
syscall:freebsd:fchmod:entry,
syscall:freebsd:fchown:entry,
syscall:freebsd:fchflags:entry,
syscall:freebsd:futimes:entry,
syscall:freebsd:futimens:entry
/IN_SCOPE/
{ LOOKUP_FD(arg0); START(this->fdpath, this->kind); }

syscall:freebsd:copy_file_range:entry
/IN_SCOPE/
{
    LOOKUP_FD(arg0);
    self->copysource = this->fdpath;
    self->copykind = this->kind;
    LOOKUP_FD(arg2);
    START(this->fdpath, this->kind);
}

syscall:freebsd:copy_file_range:return
/IN_SCOPE && self->active && errno == 0 && (int64_t)arg0 > 0/
{
    printf("ABALONE_FREEBSD\tTRACE\t%s\t%d\t%d\t%u\tcopy_file_range_read\t%u\t%d\t0\t%s\n",
        CASE_ID, pid, tid, self->seq, self->copykind, (int64_t)arg0, self->copysource);
    records++;
    self->seq++;
}

syscall:freebsd:copy_file_range:return
/IN_SCOPE && self->active && errno == 0 && (int64_t)arg0 > 0 &&
 (self->copysource == 0 || self->copysource == "" || strlen(self->copysource) >= 1023)/
{ printf("ABALONE_FREEBSD\tFAULT\tunresolved-or-truncated-copy-source\n"); }

syscall:freebsd:unlink:entry,
syscall:freebsd:rmdir:entry,
syscall:freebsd:mkdir:entry,
syscall:freebsd:mkfifo:entry,
syscall:freebsd:chmod:entry,
syscall:freebsd:chown:entry,
syscall:freebsd:lchown:entry,
syscall:freebsd:chflags:entry,
syscall:freebsd:lchflags:entry,
syscall:freebsd:utimes:entry,
syscall:freebsd:lutimes:entry,
syscall:freebsd:truncate:entry,
syscall:freebsd:rename:entry
/IN_SCOPE/
{ START_PATH(arg0, cwd[pid], 0); }

syscall:freebsd:unlinkat:entry,
syscall:freebsd:mkdirat:entry,
syscall:freebsd:mkfifoat:entry,
syscall:freebsd:fchmodat:entry,
syscall:freebsd:fchownat:entry,
syscall:freebsd:utimensat:entry,
syscall:freebsd:renameat:entry
/IN_SCOPE/
{ LOOKUP_FD(arg0); START_PATH(arg1, (AT_BASE(arg0)), 0); }

syscall:freebsd:symlink:entry,
syscall:freebsd:link:entry
/IN_SCOPE/
{ START_PATH(arg1, cwd[pid], 0); }

syscall:freebsd:symlinkat:entry
/IN_SCOPE/
{ LOOKUP_FD(arg1); START_PATH(arg2, (AT_BASE(arg1)), 0); }

syscall:freebsd:linkat:entry
/IN_SCOPE/
{ LOOKUP_FD(arg2); START_PATH(arg3, (AT_BASE(arg2)), 0); }
/* namei_getpath has already copied the operand into resident kernel storage.
 * Capture before either fast or slow lookup can rewrite the buffer. Raw user
 * pointers are matching keys only: entry-time copyinstr can fault on valid,
 * demand-paged strings, and return-time copying can observe different bytes. */
fbt::cache_fplookup:entry
/IN_SCOPE && self->active && self->userpath != 0 && self->path == "" &&
 (uintptr_t)((struct nameidata *)arg0)->ni_dirp == self->userpath/
{
    this->operand = stringof(((struct nameidata *)arg0)->ni_cnd.cn_pnbuf);
    /* This non-path marker proves a captured empty name, never missing data. */
    self->path = this->operand == "" ? "<empty-path>" : RESOLVE(this->operand, self->pathbase);
}

fbt::cache_fplookup:entry
/IN_SCOPE && self->cwdptr != 0 && self->nextcwd == "" &&
 (uintptr_t)((struct nameidata *)arg0)->ni_dirp == self->cwdptr/
{
    this->operand = stringof(((struct nameidata *)arg0)->ni_cnd.cn_pnbuf);
    self->nextcwd = RESOLVE(this->operand, self->cwdbase);
}


syscall:freebsd:socket:entry
/IN_SCOPE/
{ self->socketfamily = arg0; }

syscall:freebsd:socket:return
/IN_SCOPE && errno == 0 && (int64_t)arg0 >= 0/
{
    LOOKUP_FD(arg0);
    objectfamily[this->identity] = this->kind == 2 ? self->socketfamily : 0;
    self->badsocket = this->kind != 2;
}

syscall:freebsd:socket:return
/IN_SCOPE && errno == 0 && (int64_t)arg0 >= 0 && self->badsocket/
{ printf("ABALONE_FREEBSD\tFAULT\tunresolved-socket-object\n"); }

syscall:freebsd:socketpair:entry
/IN_SCOPE/
{ self->pairfamily = arg0; self->pairptr = arg3; }

syscall:freebsd:socketpair:return
/IN_SCOPE && errno == 0/
{
    this->pair = (int *)copyin(self->pairptr, 2 * sizeof(int));
    LOOKUP_FD(this->pair[0]);
    objectfamily[this->identity] = this->kind == 2 ? self->pairfamily : 0;
    self->badpair = this->kind != 2;
    LOOKUP_FD(this->pair[1]);
    objectfamily[this->identity] = this->kind == 2 ? self->pairfamily : 0;
    self->badpair = self->badpair || this->kind != 2;
}

syscall:freebsd:socketpair:return
/IN_SCOPE && errno == 0 && self->badpair/
{ printf("ABALONE_FREEBSD\tFAULT\tunresolved-socket-pair\n"); }

syscall:freebsd:connect:entry,
syscall:freebsd:bind:entry
/IN_SCOPE && arg2 >= 2/
{
    this->address = (uint8_t *)copyin(arg1, 2);
    self->netfamily = this->address[1];
    START(NET_PATH(self->netfamily), self->netfamily);
}

syscall:freebsd:connect:entry,
syscall:freebsd:bind:entry
/IN_SCOPE && arg2 < 2/
{ printf("ABALONE_FREEBSD\tFAULT\tinvalid-socket-address\n"); }

syscall:freebsd:listen:entry
/IN_SCOPE/
{
    LOOKUP_FD(arg0);
    self->badlisten = this->kind != 2 || objectfamily[this->identity] == 0;
    START(NET_PATH((objectfamily[this->identity])), (objectfamily[this->identity]));
}

syscall:freebsd:listen:entry
/IN_SCOPE && self->badlisten/
{ printf("ABALONE_FREEBSD\tFAULT\tunresolved-socket-family\n"); }

/* Exactly one ordinary RETURN row per captured syscall entry. */
syscall:freebsd::return
/IN_SCOPE && self->active && self->name == probefunc/
{
    printf("ABALONE_FREEBSD\tTRACE\t%s\t%d\t%d\t%u\t%s\t%u\t%d\t%d\t%s\n",
        CASE_ID, pid, tid, self->seq, self->name, self->flags,
        errno != 0 ? (int64_t)-1 : (int64_t)arg0, errno, self->path);
    records++;
    pending--;
}

syscall:freebsd::return
/IN_SCOPE && self->active && self->name == probefunc &&
 (self->path == 0 || self->path == "" || strlen(self->path) >= 1023)/
{ printf("ABALONE_FREEBSD\tFAULT\tunresolved-or-truncated-path\t%s\n", probefunc); }

syscall:freebsd::return
/IN_SCOPE && self->active && self->name == probefunc/
{ self->active = 0; self->path = 0; self->userpath = 0; self->name = 0; self->copysource = 0; }

syscall:freebsd:read:entry,
syscall:freebsd:readv:entry,
syscall:freebsd:pread:entry,
syscall:freebsd:preadv:entry,
syscall:freebsd:write:entry,
syscall:freebsd:writev:entry,
syscall:freebsd:pwrite:entry,
syscall:freebsd:pwritev:entry
/IN_SCOPE && arg0 >= 64/
{ printf("ABALONE_FREEBSD\tFAULT\tdescriptor-bound\n"); }

syscall:freebsd:open:return,
syscall:freebsd:openat:return,
syscall:freebsd:socket:return,
syscall:freebsd:dup:return,
syscall:freebsd:dup2:return
/IN_SCOPE && errno == 0 && (int64_t)arg0 >= 64/
{ printf("ABALONE_FREEBSD\tFAULT\tdescriptor-bound\n"); }

dtrace:::ERROR
{ printf("ABALONE_FREEBSD\tFAULT\tdtrace-error\t%d\n", arg1); }

dtrace:::END
/pending != 0 || creation_pending != 0/
{ printf("ABALONE_FREEBSD\tFAULT\tunpaired-returns\t%d\t%d\n", pending, creation_pending); }

dtrace:::END
{ printf("ABALONE_DTRACE_END\t%u\t%u\n", records, executions); }
