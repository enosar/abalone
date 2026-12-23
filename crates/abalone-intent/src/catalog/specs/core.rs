use crate::catalog::*;

pub(crate) const GROUPS: &[&[Spec]] = &[
    entries!(2, &[CatalogIntent::ControlFlowCheck], None, DANGER_NONE;
        ":", "[", "[[", "]]", "break", "bye", "continue", "exit",
        "false", "logout", "return", "test", "true", "usleep",
    ),
    entries!(2, &[CatalogIntent::ControlFlowCheck, CatalogIntent::TextOutput], None, DANGER_NONE;
        "leave",
    ),
    entries!(2, &[CatalogIntent::TextOutput], None, DANGER_NONE;
        "echo", "print", "printf",
    ),
    entries!(5, &[CatalogIntent::ControlFlowCheck], None, DANGER_NONE;
        "bc", "dc", "primes",
    ),
    entries!(5, &[CatalogIntent::ReadFiles], None, DANGER_NONE;
        "apropos", "arch", "b2sum", "base32", "base64", "basename", "basenc", "cal",
        "cat", "cksum", "cmp", "col", "colrm", "column", "comm", "cut",
        "date", "df", "diff", "diff3", "dir", "dircolors", "dirname", "du",
        "egrep", "expand", "expr", "factor", "fgrep", "fmt", "fold", "fstat",
        "getconf", "grep", "groups", "hd", "head", "hexdump", "hostid", "id",
        "info", "join", "jot", "lam", "last", "less", "lessecho", "locate",
        "logname", "look", "ls", "man", "mandoc", "md5", "md5sum", "more",
        "ncal", "nl", "nproc", "numfmt", "od", "pagesize", "paste", "pathchk",
        "pinky", "pr", "printenv", "ptx", "readlink", "realpath", "rev", "rmd160",
        "rs", "sdiff", "seq", "sha1", "sha1sum", "sha224sum", "sha256", "sha256sum",
        "sha384sum", "sha512", "sha512sum", "shasum", "shuf", "sleep", "sort", "stat",
        "strings", "sum",
        "systat", "tac", "tail", "tr", "tsort", "tty", "ul", "uname",
        "unexpand", "uniq", "unvis", "uptime", "users", "vdir", "vis", "w",
        "wc", "whatis", "whereis", "who", "whoami", "yes",
    ),
    entries!(5, &[CatalogIntent::SystemInspect], None, DANGER_NONE;
        "domainname", "file", "freebsd-version", "fuser", "gprof", "hostname", "kdump", "kenv",
        "kldstat", "ktrace", "ktrdump", "lastcomm", "ldd", "ldd32", "limits", "lsmod",
        "lsof", "nm", "proccontrol", "procfdcat", "procstat", "ps", "pstat", "readelf",
        "sockstat", "top", "truss",
    ),
    entries!(5, &[CatalogIntent::TextOutput], None, DANGER_NONE;
        "biff", "calendar", "from", "logger", "mesg", "msgs", "wall", "write",
    ),
    entries!(10, &[CatalogIntent::DnsResolve], Some(53), DANGER_NONE;
        "getaddrinfo", "getent",
    ),
    entries!(10, &[CatalogIntent::ReadFiles], None, DANGER_NONE;
        "addr2line", "asa", "bintrans", "bomtool", "bsdcat", "caesar", "catv",
        "cxxfilt", "elfdump", "enigma", "file2c", "fortune", "getopt", "grdc", "ident",
        "indent", "lzmainfo", "mdo", "mididump", "ministat", "morse", "number", "perror",
        "pom", "readprofile", "reformime", "scriptreplay", "size", "soelim", "tabs",
        "tcopy", "ts", "ttysize", "unifdef", "units", "uuencode", "what", "xo",
        "xohtml", "xolint", "xopo", "xstr",
    ),
    entries!(10, &[CatalogIntent::SystemInspect], None, DANGER_NONE;
        "alias", "autoload", "banner", "bind", "bindkey", "bsddialog", "bsdiff", "caller",
        "cd", "chdir", "compadd", "comparguments", "compcall", "compctl", "compdescribe", "compfiles",
        "compgen", "compgroups", "complete", "compopt", "compquote", "comptags", "comptry", "compvalues",
        "cpuset", "ctlstat", "dirs", "disable", "dmesg", "echotc", "echoti", "emulate",
        "etdump", "free", "functions", "gcore", "genl", "getcap",
        "gh-bc", "hash", "help", "hesinfo", "history", "iscsictl", "klogd", "limit",
        "locale", "lock", "lockf", "log", "logread", "lorder", "mkimg", "mt",
        "ncurses", "pkgconf", "popd", "posixmqcontrol", "posixshmcontrol", "protect", "pushd", "pushln",
        "pwd", "r", "random", "rehash", "revoke", "runat", "sched", "sdiotool",
        "shopt", "so", "spdxtool", "syslogd", "times", "ttyctl",
        "type", "ulimit", "umask", "unalias", "unfunction", "unhash", "unlimit", "usbhidaction",
        "usbhidctl", "vmstat", "whence", "where", "which", "zcompile", "zformat",
        "zle", "zparseopts", "zprof", "zregexparse", "zstyle",
    ),
    entries!(10, &[CatalogIntent::ArbitraryExec, CatalogIntent::SystemInspect], None, DANGER_NONE;
        "fc",
    ),
    entries!(10, &[CatalogIntent::VariableAssignment], None, DANGER_NONE;
        "declare", "export", "float", "getln", "getopts", "integer", "let", "local",
        "mapfile", "read", "readarray", "readonly", "set", "setopt", "shift", "typeset",
        "unset", "unsetopt", "vared",
    ),
    entries!(15, &[CatalogIntent::DnsResolve], Some(43), DANGER_NONE;
        "whois",
    ),
    entries!(15, &[CatalogIntent::DnsResolve], Some(53), DANGER_NONE;
        "dig", "dog", "drill", "host", "nslookup",
    ),
    entries!(15, &[CatalogIntent::ReadFiles], None, DANGER_FIND;
        "find",
    ),
    entries!(15, &[CatalogIntent::ReadFiles], None, DANGER_SED;
        "sed",
    ),
    entries!(15, &[CatalogIntent::SystemInspect], None, DANGER_NONE;
        "backlight", "beep", "bluetooth", "busybox", "chvt", "clear", "deallocvt", "dumpkmap",
        "dumpleases", "eject", "freeramdisk", "getty", "hdparm", "hwclock", "kbd_mode", "length",
        "libc_nss", "loadfont", "loadkmap", "lpd", "lpq", "lpr", "lsvfs",
        "microcom", "mountpoint", "nmeter", "ofed", "popmaildir", "raidautorun", "rctl",
        "rdev", "reset", "resize", "resizewin", "rpm2cpio", "rtcwake", "rx", "showkey",
        "stty", "sync", "vlock", "volname", "vtfontcvt",
    ),
    entries!(15, &[CatalogIntent::ArbitraryExec, CatalogIntent::SystemInspect], None, DANGER_NONE;
        "openvt",
    ),
    entries!(15, &[CatalogIntent::WriteFiles], None, DANGER_NONE;
        "fsync",
    ),
    entries!(20, &[CatalogIntent::ArbitraryExec], None, DANGER_NONE;
        "builtin", "command", "stdbuf", "timeout",
    ),
    entries!(20, &[CatalogIntent::NetworkSend, CatalogIntent::NetworkReceive], None, DANGER_NONE;
        "finger", "fping", "ping", "ping6", "rup", "ruptime", "rusers", "rwall",
        "rwho", "rwhod", "talk",
    ),
    entries!(20, &[CatalogIntent::ArbitraryExec, CatalogIntent::NetworkSend, CatalogIntent::NetworkReceive, CatalogIntent::SystemInspect], None, DANGER_NONE;
        "proxychains", "torsocks",
    ),
    entries!(20, &[CatalogIntent::NetworkSend, CatalogIntent::NetworkReceive, CatalogIntent::SystemInspect], None, DANGER_NONE;
        "arp", "arping", "cloudflared", "ethtool", "ifconfig", "ifdown", "ifenslave", "ifmcstat",
        "ifplugd", "ifup", "ip", "ipaddr", "ipcalc", "ipfw", "iplink", "iproute",
        "iprule", "iptunnel", "iw", "mitmproxy", "nameif", "ndp", "netstat", "ngrok",
        "nmcli", "openvpn", "pfctl", "pscan", "route", "ss", "sshuttle", "stunnel",
        "tailscale", "wg", "wg-quick", "zftp", "zsocket", "ztcp",
    ),
    entries!(10, &[CatalogIntent::WriteFiles], None, DANGER_NONE;
        "add-shell", "remove-shell",
    ),
];
