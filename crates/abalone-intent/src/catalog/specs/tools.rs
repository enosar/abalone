use crate::catalog::*;

pub(crate) const GROUPS: &[&[Spec]] = &[
    entries!(40, &[CatalogIntent::ArbitraryExec], None, DANGER_NONE;
        "ash", "awk", "bash", "bmake", "c89", "c99", "cc", "clang", "csh",
        "dash", "dtc", "enable", "g++", "gawk", "gcc", "gmake", "ksh", "kyua", "lex",
        "m4", "make", "mawk", "nawk", "run-parts", "sh", "tcsh", "yacc", "zmodload", "zpty",
        "zsh",
    ),
    entries!(40, &[CatalogIntent::ModifyFiles], None, DANGER_NONE;
        "acpid", "adjtimex", "chpasswd", "cryptpw", "delgroup",
        "deluser", "dpkg", "mkpasswd", "rpm",
    ),
    entries!(40, &[CatalogIntent::ModifyFiles, CatalogIntent::NetworkSend, CatalogIntent::NetworkReceive], None, DANGER_NONE;
        "apk", "apt", "apt-get",
    ),
    entries!(40, &[CatalogIntent::NetworkListen, CatalogIntent::NetworkSend, CatalogIntent::NetworkReceive], None, DANGER_NONE;
        "fakeidentd", "tcpsvd", "udpsvd",
    ),
    entries!(40, &[CatalogIntent::NetworkSend, CatalogIntent::NetworkReceive], None, DANGER_NONE;
        "brctl", "dhcprelay", "ftpget", "ftpput", "tftpd", "udhcpc", "udhcpd", "zcip",
    ),
    entries!(40, &[CatalogIntent::ProcessControl], None, DANGER_NONE;
        "crond",
    ),
    entries!(45, &[CatalogIntent::NetworkSend, CatalogIntent::NetworkReceive], Some(22), DANGER_NONE;
        "rcp", "rlogin", "rsh",
    ),
    entries!(45, &[CatalogIntent::NetworkSend, CatalogIntent::NetworkReceive, CatalogIntent::ReadFiles], Some(22), DANGER_NONE;
        "ssh-copy-id", "ssh-keyscan",
    ),
    entries!(45, &[CatalogIntent::NetworkSend, CatalogIntent::NetworkReceive, CatalogIntent::ReadFiles, CatalogIntent::WriteFiles], Some(22), DANGER_NONE;
        "rclone", "rsync", "scp", "sftp",
    ),
    entries!(45, &[CatalogIntent::NetworkListen, CatalogIntent::NetworkSend, CatalogIntent::NetworkReceive], Some(80), DANGER_NONE;
        "caddy", "haproxy", "nginx", "traefik",
    ),
    entries!(45, &[CatalogIntent::ArbitraryExec, CatalogIntent::NetworkSend, CatalogIntent::NetworkReceive], None, DANGER_NONE;
        "argocd", "aws", "buildah", "colima", "crictl", "crun", "ctr", "docker",
        "docker-compose", "eksctl", "flux", "helm", "helmfile", "incus", "istioctl", "k3d",
        "k3s", "k9s", "kind", "ko", "kubectl", "kubectx", "kubens", "kubeseal",
        "kustomize", "lima", "limactl", "linkerd", "lxc", "minikube", "multipass", "nerdctl",
        "orbctl", "packer", "podman", "podman-compose", "qemu-img", "qemu-system-x86_64", "runc", "skaffold",
        "skopeo", "stern", "tilt", "vagrant", "vboxmanage", "velero", "virsh", "virt-install",
    ),
    entries!(45, &[CatalogIntent::ModifyFiles], None, DANGER_PERM;
        "chattr", "chflags", "chgrp", "chmod", "chown", "extattr", "extattrctl", "getfacl",
        "lsattr", "setfacl",
    ),
    entries!(45, &[CatalogIntent::NetworkListen, CatalogIntent::NetworkSend, CatalogIntent::NetworkReceive], None, DANGER_NONE;
        "ftpd", "httpd", "inetd", "telnetd",
    ),
    entries!(45, &[CatalogIntent::NetworkSend, CatalogIntent::NetworkReceive], None, DANGER_NONE;
        "masscan", "nmap", "rustscan",
    ),
    entries!(45, &[CatalogIntent::ProcessControl], None, DANGER_NONE;
        "at", "atq", "atrm", "batch", "bg", "chrt", "cron", "crontab",
        "disown", "fg", "init", "inotifyd", "ionice", "jobs", "killall5", "nice", "nohup",
        "pgrep", "pidof", "pwait", "renice", "runlevel", "runsv", "runsvdir", "setsid",
        "start-stop-daemon", "suspend", "sv", "svlogd", "taskset", "trap", "wait", "watchdog",
    ),
    entries!(45, &[CatalogIntent::ProcessControl], None, DANGER_SIGNAL;
        "kill", "killall", "pkill",
    ),
    entries!(50, &[CatalogIntent::DeleteFiles], None, DANGER_DELETE;
        "rmdir",
    ),
    entries!(50, &[CatalogIntent::ModifyFiles], None, DANGER_PERM;
        "chcon",
    ),
    entries!(55, &[CatalogIntent::NetworkSend, CatalogIntent::NetworkReceive, CatalogIntent::ArbitraryExec], Some(22), DANGER_NONE;
        "mosh", "ssh",
    ),
    entries!(55, &[CatalogIntent::NetworkSend, CatalogIntent::NetworkReceive], None, DANGER_NONE;
        "nc", "ncat", "netcat", "socat",
    ),
    entries!(60, &[CatalogIntent::ArbitraryExec], None, DANGER_NONE;
        "hush",
    ),
];
