use crate::catalog::*;

pub(crate) const GROUPS: &[&[Spec]] = &[
    entries!(40, &[CatalogIntent::ArbitraryExec], None, DANGER_NONE;
        "ash", "awk", "bash", "bmake", "c89", "c99", "cc", "clang", "csh",
        "dash", "dtc", "enable", "g++", "gawk", "gcc", "gmake", "ksh", "kyua", "lex",
        "m4", "make", "mawk", "nawk", "run-parts", "sh", "tcsh", "yacc", "zmodload", "zpty",
        "zsh",
    ),
    entries!(40, &[CatalogIntent::ModifyFiles], None, DANGER_NONE;
        "acpid", "adjtimex", "chpasswd", "delgroup",
        "deluser", "dpkg", "rpm",
    ),
    entries!(40, &[CatalogIntent::TextOutput], None, DANGER_NONE;
        "cryptpw", "mkpasswd",
    ),
    entries!(40, &[CatalogIntent::ModifyFiles, CatalogIntent::NetworkSend, CatalogIntent::NetworkReceive], None, DANGER_NONE;
        "apk", "apt", "apt-get",
    ),
    entries!(40, &[CatalogIntent::NetworkListen, CatalogIntent::NetworkSend, CatalogIntent::NetworkReceive], None, DANGER_NONE;
        "fakeidentd",
    ),
    entries!(40, &[CatalogIntent::ArbitraryExec, CatalogIntent::NetworkListen, CatalogIntent::NetworkSend, CatalogIntent::NetworkReceive], None, DANGER_NONE;
        "tcpsvd", "udpsvd",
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
        "disown", "fg", "init", "ionice", "jobs", "killall5", "nice", "nohup",
        "pgrep", "pidof", "pwait", "renice", "runlevel", "runsv", "runsvdir", "setsid",
        "suspend", "sv", "svlogd", "taskset", "trap", "wait", "watchdog",
    ),
    entries!(45, &[CatalogIntent::ArbitraryExec, CatalogIntent::ProcessControl], None, DANGER_NONE;
        "inotifyd", "start-stop-daemon",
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
    entries!(45, &[CatalogIntent::ArbitraryExec, CatalogIntent::NetworkSend, CatalogIntent::NetworkReceive], None, DANGER_NONE;
        "aws-vault", "sam", "cdk", "gcloud", "gsutil", "bq", "az", "azd", "oci", "doctl", "hcloud",
        "flyctl", "vercel", "netlify", "heroku", "railway", "wrangler", "supabase", "firebase",
        "terraform", "tofu", "terragrunt", "pulumi", "ansible", "ansible-playbook",
        "ansible-galaxy", "chef", "puppet", "salt", "nomad", "consul", "etcdctl",
    ),
    entries!(35, &[CatalogIntent::ReadFiles, CatalogIntent::NetworkSend, CatalogIntent::NetworkReceive], None, DANGER_NONE;
        "tflint", "tfsec", "checkov", "infracost", "ansible-lint",
    ),
    entries!(30, &[CatalogIntent::ReadFiles, CatalogIntent::TextOutput], None, DANGER_NONE;
        "jq",
    ),
    entries!(35, &[CatalogIntent::ReadFiles, CatalogIntent::WriteFiles], None, DANGER_NONE;
        "ansible-vault",
    ),
    entries!(40, &[CatalogIntent::NetworkSend, CatalogIntent::NetworkReceive], None, DANGER_NONE;
        "vault",
    ),
    entries!(45, &[CatalogIntent::ArbitraryExec, CatalogIntent::ReadFiles, CatalogIntent::WriteFiles, CatalogIntent::ModifyFiles, CatalogIntent::NetworkSend, CatalogIntent::NetworkReceive], None, DANGER_NONE;
        "rustc", "cargo", "cargo-nextest", "cargo-watch", "wasm-pack", "trunk", "maturin",
        "node", "npm", "npx", "yarn", "pnpm", "pnpx", "bun", "bunx", "deno", "tsc", "tsx",
        "esbuild", "vite", "webpack", "turbo", "nx", "jest", "vitest", "playwright", "cypress",
        "python", "python3", "pip", "pip3", "pipx", "uv", "poetry", "pdm", "conda", "mamba",
        "virtualenv", "pytest", "tox", "jupyter",
    ),
    entries!(40, &[CatalogIntent::ArbitraryExec, CatalogIntent::ModifyFiles, CatalogIntent::NetworkSend, CatalogIntent::NetworkReceive], None, DANGER_NONE;
        "rustup", "nvm", "fnm", "volta", "pyenv",
    ),
    entries!(35, &[CatalogIntent::ReadFiles, CatalogIntent::ModifyFiles, CatalogIntent::WriteFiles], None, DANGER_NONE;
        "rustfmt", "eslint", "prettier", "biome", "ruff", "black", "isort",
    ),
    entries!(35, &[CatalogIntent::ReadFiles, CatalogIntent::NetworkSend, CatalogIntent::NetworkReceive], None, DANGER_NONE;
        "cargo-audit", "cargo-deny",
    ),
    entries!(40, &[CatalogIntent::ArbitraryExec, CatalogIntent::ReadFiles, CatalogIntent::WriteFiles], None, DANGER_NONE;
        "sccache",
    ),
    entries!(35, &[CatalogIntent::ReadFiles], None, DANGER_NONE;
        "flake8", "pylint", "mypy", "pyright", "bandit",
    ),
];
