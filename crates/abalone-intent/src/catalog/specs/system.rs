use crate::catalog::*;

pub(crate) const GROUPS: &[&[Spec]] = &[
    entries!(35, &[CatalogIntent::SystemInspect], None, DANGER_NONE;
        "journalctl", "systemctl",
    ),
    entries!(60, &[CatalogIntent::ExternalCommand], None, DANGER_NONE;
        "blkid", "clri", "dump", "dumpfs", "fdisk", "findfs", "fsck", "fsck_ffs",
        "fsck.minix", "fsck_msdosfs", "growfs", "losetup", "md", "mdconfig", "mdmfs", "mkdosfs",
        "mksnap_ffs", "mkswap", "newfs", "newfs_msdos", "nfsstat", "pivot_root",
        "quota", "restore", "swapoff", "swapon", "switch_root", "tunefs",
    ),
    entries!(50, &[CatalogIntent::ModifyFiles, CatalogIntent::PrivilegeEscalation], None, DANGER_NONE;
        "setcap", "sysctl",
    ),
    entries!(60, &[CatalogIntent::PrivilegeEscalation], None, DANGER_NONE;
        "addgroup", "adduser", "chkgrp", "chpass", "chpst", "depmod", "envdir", "envuidgid",
        "flash_lock", "flash_unlock", "insmod", "login",
        "logins", "modprobe", "newgrp", "pamtest", "passwd", "pw", "rmmod",
        "setuidgid", "softlimit", "sulogin", "vigr", "vipw",
    ),
    entries!(60, &[CatalogIntent::PrivilegeEscalation, CatalogIntent::NetworkSend, CatalogIntent::NetworkReceive], None, DANGER_NONE;
        "fail2ban-client", "firewall-cmd", "ip6tables", "iptables", "nft", "ufw",
    ),
    entries!(65, &[CatalogIntent::DeleteFiles], None, DANGER_DELETE;
        "bfg", "git-filter-repo", "rm", "shred", "unlink",
    ),
    entries!(70, &[CatalogIntent::ArbitraryExec], None, DANGER_NONE;
        ".", "eval", "exec", "source",
    ),
    entries!(70, &[CatalogIntent::WriteFiles], None, DANGER_NONE;
        "dd",
    ),
    entries!(85, &[CatalogIntent::ExternalCommand], None, DANGER_NONE;
        "mkfs", "mkfs.ext4", "mkfs.minix", "mkfs.vfat", "mkfs.xfs", "mount", "umount",
    ),
    entries!(85, &[CatalogIntent::PrivilegeEscalation], None, DANGER_NONE;
        "chroot", "doas", "runcon", "su", "sudo",
    ),
    entries!(85, &[CatalogIntent::ProcessControl], None, DANGER_NONE;
        "halt", "poweroff", "reboot", "shutdown", "zzz",
    ),
];
