use crate::catalog::*;

pub(crate) const GROUPS: &[&[Spec]] = &[
    entries!(25, &[CatalogIntent::NetworkSend, CatalogIntent::NetworkReceive], Some(2049), DANGER_NONE;
        "mountd", "nfsd", "showmount",
    ),
    entries!(25, &[CatalogIntent::NetworkListen, CatalogIntent::DnsResolve], Some(53), DANGER_NONE;
        "dnsd",
    ),
    entries!(25, &[CatalogIntent::ArbitraryExec], None, DANGER_NONE;
        "time",
    ),
    entries!(25, &[CatalogIntent::ModifyFiles], None, DANGER_NONE;
        "ex", "nano", "vim",
    ),
    entries!(25, &[CatalogIntent::NetworkSend, CatalogIntent::NetworkReceive], None, DANGER_NONE;
        "chat", "cu", "mtr", "ppp", "pppd", "rdate", "rpcinfo", "slattach",
        "smbutil", "tip", "tracepath", "traceroute", "traceroute6", "ypcat", "ypmatch", "ypwhich",
    ),
    entries!(25, &[CatalogIntent::ProcessControl], None, DANGER_NONE;
        "ipcrm", "ipcs",
    ),
    entries!(25, &[CatalogIntent::ReadFiles, CatalogIntent::WriteFiles], None, DANGER_NONE;
        "age", "cfssl", "gpg", "gpg2", "mkcert", "openssl", "sops",
        "step",
    ),
    entries!(25, &[CatalogIntent::ReadFiles, CatalogIntent::WriteFiles, CatalogIntent::NetworkSend, CatalogIntent::NetworkReceive], None, DANGER_NONE;
        "certbot",
    ),
    entries!(25, &[CatalogIntent::SystemInspect], None, DANGER_ENV;
        "env",
    ),
    entries!(25, &[CatalogIntent::WriteFiles], None, DANGER_NONE;
        "cap_mkdb", "compile_et", "ctags", "elfcopy", "gencat", "iconv", "localedef", "makemime",
        "mkcsmapper", "mkcsmapper_static", "mkdep", "mkesdb", "mkesdb_static", "mkstr", "mkuzip", "rpcgen",
        "script", "uudecode", "uuidgen",
    ),
    entries!(25, &[CatalogIntent::WriteFiles], None, DANGER_TEE;
        "tee",
    ),
    entries!(30, &[CatalogIntent::NetworkSend, CatalogIntent::NetworkReceive], Some(21), DANGER_NONE;
        "ftp", "lftp",
    ),
    entries!(30, &[CatalogIntent::NetworkSend, CatalogIntent::NetworkReceive], Some(25), DANGER_NONE;
        "mail", "rmail", "sendmail", "vacation",
    ),
    entries!(30, &[CatalogIntent::NetworkSend, CatalogIntent::NetworkReceive], Some(443), DANGER_CURL;
        "curl",
    ),
    entries!(30, &[CatalogIntent::NetworkSend, CatalogIntent::NetworkReceive], Some(443), DANGER_WGET;
        "wget",
    ),
    entries!(30, &[CatalogIntent::NetworkSend, CatalogIntent::NetworkReceive], Some(80), DANGER_NONE;
        "http",
    ),
    entries!(30, &[CatalogIntent::NetworkSend, CatalogIntent::NetworkReceive], Some(443), DANGER_NONE;
        "https", "xh",
    ),
    entries!(30, &[CatalogIntent::NetworkSend, CatalogIntent::NetworkReceive], None, DANGER_FORCE;
        "aria2c",
    ),
    entries!(30, &[CatalogIntent::NetworkSend, CatalogIntent::NetworkReceive, CatalogIntent::ModifyFiles], Some(443), DANGER_NONE;
        "gh", "glab",
    ),
    entries!(30, &[CatalogIntent::NetworkSend, CatalogIntent::NetworkReceive], Some(69), DANGER_NONE;
        "tftp",
    ),
    entries!(30, &[CatalogIntent::NetworkSend, CatalogIntent::NetworkReceive], Some(80), DANGER_NONE;
        "fetch",
    ),
    entries!(30, &[CatalogIntent::NetworkSend, CatalogIntent::NetworkReceive, CatalogIntent::ModifyFiles], None, DANGER_FORCE;
        "cvs", "fossil", "git", "git-lfs", "hg", "hub", "jj", "svn", "tea",
    ),
    entries!(30, &[CatalogIntent::ModifyFiles], None, DANGER_FORCE;
        "delta", "diff-so-fancy", "gitleaks", "lazygit", "pre-commit", "tig",
    ),
    entries!(30, &[CatalogIntent::NetworkSend, CatalogIntent::NetworkReceive], None, DANGER_NONE;
        "iperf", "iperf3",
    ),
    entries!(30, &[CatalogIntent::ReadFiles, CatalogIntent::WriteFiles], None, DANGER_NONE;
        "ssh-keygen",
    ),
    entries!(30, &[CatalogIntent::SystemInspect], None, DANGER_NONE;
        "devmem",
    ),
    entries!(30, &[CatalogIntent::WriteFiles], None, DANGER_FORCE;
        "ar", "bunzip2", "bzcat", "bzip2", "bzip2recover", "compress", "cpio",
        "gunzip", "gzip", "lzmacat", "lzop", "lzopcat", "mkdir", "mkfifo", "mknod",
        "mktemp", "pax", "tar", "touch", "truncate", "uncompress", "unlzma",
        "unlzop", "unxz", "unzip", "xinstall", "xz", "xzdec", "zcat", "zip",
        "zstd",
    ),
    entries!(30, &[CatalogIntent::WriteFiles, CatalogIntent::ReadFiles], None, DANGER_FORCE;
        "cp", "csplit", "install", "link", "ln", "mv", "split",
    ),
    entries!(35, &[CatalogIntent::ArbitraryExec], None, DANGER_NONE;
        "setarch", "watch", "xargs",
    ),
    entries!(35, &[CatalogIntent::ModifyFiles], None, DANGER_NONE;
        "apply", "brandelf", "chio", "dos2unix", "ed", "ee", "elfctl", "fbset",
        "fbsplash", "fdflush", "fdformat", "mdev", "patch", "setconsole", "setfont", "setkeycodes",
        "setlogcons", "unix2dos", "vconfig", "vi",
    ),
    entries!(35, &[CatalogIntent::NetworkReceive], None, DANGER_NONE;
        "tcpdump", "tshark",
    ),
    entries!(35, &[CatalogIntent::ProcessControl], None, DANGER_NONE;
        "ssh-add", "ssh-agent",
    ),
    entries!(40, &[CatalogIntent::NetworkSend, CatalogIntent::NetworkReceive], Some(23), DANGER_NONE;
        "telnet",
    ),
];
