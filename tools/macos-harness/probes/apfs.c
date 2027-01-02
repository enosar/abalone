/* Private-fixture APFS probes. No copy fallback, mounting, or disk mutation. */
#if defined(__APPLE__)
#include <sys/clonefile.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <copyfile.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

static int fail(const char *operation) {
    int saved_errno = errno;
    fprintf(stderr, "%s: %s\n", operation, strerror(saved_errno));
    return 1;
}

/* Writes are restricted to leaf names in the already-private case cwd. */
static int leaf(const char *path) {
    return path[0] != '\0' && strcmp(path, ".") != 0 &&
           strcmp(path, "..") != 0 && strchr(path, '/') == NULL;
}

static int regular_source(const char *path) {
    struct stat st;
    if (!leaf(path)) {
        errno = EINVAL;
        return -1;
    }
    if (lstat(path, &st) != 0) return -1;
    if (!S_ISREG(st.st_mode)) {
        errno = EINVAL;
        return -1;
    }
    return 0;
}

static int new_destination(const char *path) {
    struct stat st;
    if (!leaf(path)) {
        errno = EINVAL;
        return -1;
    }
    if (lstat(path, &st) == 0) {
        errno = EEXIST;
        return -1;
    }
    return errno == ENOENT ? 0 : -1;
}

static int sparse(const char *path) {
    if (new_destination(path) != 0) return fail("sparse destination");
    int fd = open(path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, 0600);
    if (fd < 0) return fail("open sparse fixture");
    int result = 0;
    ssize_t wrote;
    do { wrote = pwrite(fd, "A", 1, 0); } while (wrote < 0 && errno == EINTR);
    if (wrote != 1) {
        if (wrote >= 0) errno = EIO;
        result = fail("write sparse first byte");
    }
    if (result == 0) {
        do { wrote = pwrite(fd, "Z", 1, (off_t)8 * 1024 * 1024); }
        while (wrote < 0 && errno == EINTR);
        if (wrote != 1) {
            if (wrote >= 0) errno = EIO;
            result = fail("write sparse last byte");
        }
    }
    if (result == 0 && fsync(fd) != 0) result = fail("fsync sparse fixture");
    if (close(fd) != 0) result = fail("close sparse fixture");
    if (result == 0 && puts("SPARSE_OK") == EOF) return fail("stdout");
    return result;
}

int main(int argc, char **argv) {
    if (argc == 3 && strcmp(argv[1], "filesystem") == 0) {
        struct statfs fs;
        if (statfs(argv[2], &fs) != 0) return fail("statfs");
        if (printf("%s\n", fs.f_fstypename) < 0) return fail("stdout");
        return 0;
    }
    if (argc == 3 && strcmp(argv[1], "sparse") == 0) return sparse(argv[2]);
    if (argc == 4 && (strcmp(argv[1], "clone") == 0 ||
                      strcmp(argv[1], "copyfile-clone") == 0)) {
        if (regular_source(argv[2]) != 0) return fail("clone source");
        if (new_destination(argv[3]) != 0) return fail("clone destination");
        const char *message;
        if (strcmp(argv[1], "clone") == 0) {
            if (clonefile(argv[2], argv[3], 0) != 0) return fail("clonefile");
            message = "CLONEFILE_OK";
        } else {
            if (copyfile(argv[2], argv[3], NULL,
                         COPYFILE_CLONE_FORCE | COPYFILE_ACL | COPYFILE_EXCL |
                         COPYFILE_NOFOLLOW) != 0) return fail("copyfile clone force");
            message = "COPYFILE_CLONE_FORCE_OK";
        }
        if (puts(message) == EOF) return fail("stdout");
        return 0;
    }
    fputs("usage: apfs-probe filesystem PATH | clone SRC DST | copyfile-clone SRC DST | sparse PATH\n", stderr);
    return 2;
}
#else
#include <stdio.h>
int main(void) {
    fputs("apfs-probe requires native macOS; no emulated copy semantics\n", stderr);
    return 2;
}
#endif
