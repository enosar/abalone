#define _GNU_SOURCE
#include <sys/mount.h>
#include <sys/reboot.h>
#include <sys/syscall.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <unistd.h>
#include <string.h>
#include <stdlib.h>
#include <stdio.h>
#include <errno.h>

// Minimal initramfs init.  Only needed on kernels where virtio-blk/ext4 are
// modules (notably the pinned x86_64 kernel): load the tiny module set, mount
// the read-only ext4 rootfs image, and hand PID 1 to /init on that rootfs.
static void load_module(const char *path) {
    int fd = open(path, O_RDONLY);
    if (fd < 0)
        return;
    if (syscall(SYS_finit_module, fd, "", 0) != 0 && errno != EEXIST)
        dprintf(2, "boot-init: %s: %s\n", path, strerror(errno));
    close(fd);
}

int main(void) {
    mkdir("/dev", 0755);
    mkdir("/newroot", 0755);
    if (mount("devtmpfs", "/dev", "devtmpfs", 0, NULL) && errno != EBUSY)
        perror("boot-init: mount dev");
    int fd = open("/dev/console", O_RDWR);
    if (fd >= 0) {
        dup2(fd, 0);
        dup2(fd, 1);
        dup2(fd, 2);
        if (fd > 2)
            close(fd);
    }

    const char *modules[] = {
        "/lib/modules/virtio_ring.ko",
        "/lib/modules/virtio.ko",
        "/lib/modules/virtio_pci_legacy_dev.ko",
        "/lib/modules/virtio_pci_modern_dev.ko",
        "/lib/modules/virtio_pci.ko",
        "/lib/modules/virtio_blk.ko",
        "/lib/modules/crc16.ko",
        "/lib/modules/mbcache.ko",
        "/lib/modules/jbd2.ko",
        "/lib/modules/ext4.ko",
    };
    for (size_t i = 0; i < sizeof(modules) / sizeof(modules[0]); i++)
        load_module(modules[i]);

    int mounted = 0;
    for (int attempt = 0; attempt < 50; attempt++) {
        if (mount("/dev/vda", "/newroot", "ext4", MS_RDONLY, NULL) == 0) {
            mounted = 1;
            break;
        }
        if (errno != ENODEV && errno != ENOENT)
            dprintf(2, "boot-init: mount /dev/vda: %s\n", strerror(errno));
        usleep(100000);
    }
    if (!mounted) {
        dprintf(2, "boot-init: failed to mount read-only rootfs\n");
        sync();
        reboot(RB_POWER_OFF);
        return 1;
    }
    if (chdir("/newroot") != 0 || chroot(".") != 0) {
        perror("boot-init: chroot");
        sync();
        reboot(RB_POWER_OFF);
        return 1;
    }
    execl("/init", "init", (char *)0);
    perror("boot-init: exec /init");
    sync();
    reboot(RB_POWER_OFF);
    return 1;
}
