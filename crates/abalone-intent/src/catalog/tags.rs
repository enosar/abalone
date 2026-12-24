//! Curated primary-purpose tags for cataloged commands.
//!
//! Tag sets are exposed on [`CatalogEntry`](super::CatalogEntry), lowered
//! [`CommandIntent`](crate::intent::CommandIntent) values (including delegated
//! wrapper programs), and Cedar execute context as `context.tags`.
//!
//! Curated tags capture primary purposes; operational tags derived from catalog
//! intents (`file_operations`, `network`, `dns`, `process_management`) and
//! `shell_builtins` fill remaining slots up to three tags. Uncategorized
//! utilities and shell built-ins fall back to `utilities`/`shell_builtins`.

use crate::catalog::CatalogIntent;
use crate::coreutils::CoreutilFamily;
use crate::vocab::CommandTag;

/// Compact bit set over the [`CommandTag`] vocabulary.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct CommandTagSet(u64);

impl CommandTagSet {
    /// Empty tag set.
    pub const EMPTY: Self = Self(0);

    /// Construct a tag set from a slice of tags.
    #[must_use]
    pub const fn from_tags(tags: &[CommandTag]) -> Self {
        let mut bits = 0u64;
        let mut index = 0usize;
        while index < tags.len() {
            bits |= tag_bit(tags[index]);
            index += 1;
        }
        Self(bits)
    }

    /// Construct a single-tag set.
    #[must_use]
    pub const fn from_tag(tag: CommandTag) -> Self {
        Self(tag_bit(tag))
    }

    /// Set union.
    #[must_use]
    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    /// Whether `tag` is present.
    #[must_use]
    pub const fn contains(self, tag: CommandTag) -> bool {
        self.0 & tag_bit(tag) != 0
    }

    /// Remove `tag` from the set.
    #[must_use]
    pub const fn without(self, tag: CommandTag) -> Self {
        Self(self.0 & !tag_bit(tag))
    }

    /// Whether the set is empty.
    #[must_use]
    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }

    /// Number of tags in the set.
    #[must_use]
    pub const fn len(self) -> usize {
        self.0.count_ones() as usize
    }

    /// Iterate tags in declaration order.
    pub fn iter(self) -> impl Iterator<Item = CommandTag> {
        CommandTag::ALL
            .iter()
            .copied()
            .filter(move |tag| self.contains(*tag))
    }

    /// Canonical snake_case tag names in declaration order.
    #[must_use]
    pub fn names(self) -> Vec<&'static str> {
        self.iter().map(|tag| tag.as_str()).collect()
    }
}

impl std::fmt::Debug for CommandTagSet {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_set()
            .entries(self.iter().map(|tag| tag.as_str()))
            .finish()
    }
}

const fn tag_bit(tag: CommandTag) -> u64 {
    1u64 << (tag as u32)
}

const FILESYSTEM: &[&str] = &[
    "blkid",
    "clri",
    "df",
    "du",
    "dump",
    "dumpfs",
    "fdisk",
    "findfs",
    "fsck",
    "fsck.minix",
    "fsck_ffs",
    "fsck_msdosfs",
    "growfs",
    "losetup",
    "md",
    "mdconfig",
    "mdmfs",
    "mkdir",
    "mkdosfs",
    "mkfifo",
    "mkfs",
    "mkfs.ext4",
    "mkfs.minix",
    "mkfs.vfat",
    "mkfs.xfs",
    "mknod",
    "mksnap_ffs",
    "mkswap",
    "mktemp",
    "mount",
    "mountd",
    "newfs",
    "newfs_msdos",
    "nfsd",
    "pivot_root",
    "quota",
    "readlink",
    "realpath",
    "restore",
    "showmount",
    "split",
    "stat",
    "swapoff",
    "swapon",
    "switch_root",
    "truncate",
    "tunefs",
    "umount",
];

const TEXT_PROCESSING: &[&str] = &[
    "apply",
    "awk",
    "caesar",
    "cmp",
    "col",
    "colrm",
    "column",
    "comm",
    "cut",
    "delta",
    "diff",
    "diff-so-fancy",
    "diff3",
    "dos2unix",
    "ed",
    "egrep",
    "ex",
    "expand",
    "fgrep",
    "fmt",
    "fold",
    "gawk",
    "grep",
    "hd",
    "head",
    "hexdump",
    "indent",
    "join",
    "look",
    "mawk",
    "more",
    "nano",
    "nawk",
    "nl",
    "od",
    "paste",
    "patch",
    "pr",
    "ptx",
    "rev",
    "sdiff",
    "sed",
    "sort",
    "strings",
    "tac",
    "tail",
    "tr",
    "tsort",
    "unexpand",
    "unifdef",
    "uniq",
    "unix2dos",
    "vi",
    "vim",
    "wc",
];

const ARCHIVES_COMPRESSION: &[&str] = &[
    "ar",
    "bsdcat",
    "bunzip2",
    "bzcat",
    "bzip2",
    "bzip2recover",
    "compress",
    "cpio",
    "gunzip",
    "gzip",
    "lzmacat",
    "lzop",
    "lzopcat",
    "pax",
    "tar",
    "uncompress",
    "unlzma",
    "unlzop",
    "unxz",
    "unzip",
    "xz",
    "xzdec",
    "zcat",
    "zip",
    "zstd",
];

const ENCODING: &[&str] = &[
    "age", "base32", "base64", "basenc", "bintrans", "gpg", "gpg2", "iconv", "makemime", "openssl",
    "uudecode", "unvis", "uuencode", "vis",
];

const CRYPTOGRAPHY: &[&str] = &[
    "age",
    "ansible-vault",
    "certbot",
    "cfssl",
    "cryptpw",
    "enigma",
    "gpg",
    "gpg2",
    "kubeseal",
    "mkcert",
    "mkpasswd",
    "openssl",
    "sops",
    "ssh-keygen",
    "step",
];

const HASHING: &[&str] = &[
    "b2sum",
    "cksum",
    "md5",
    "md5sum",
    "rmd160",
    "sha1",
    "sha1sum",
    "sha224sum",
    "sha256",
    "sha256sum",
    "sha384sum",
    "sha512",
    "sha512sum",
    "shasum",
    "sum",
];

const PARSERS: &[&str] = &[
    "awk", "dtc", "egrep", "fgrep", "gawk", "grep", "indent", "lex", "m4", "mawk", "nawk", "sed",
    "unifdef", "yacc",
];

const DEVELOPMENT: &[&str] = &[
    "apk",
    "apt",
    "apt-get",
    "bandit",
    "bfg",
    "biome",
    "black",
    "bmake",
    "bun",
    "bunx",
    "cargo",
    "cargo-audit",
    "cargo-deny",
    "cargo-nextest",
    "cargo-watch",
    "conda",
    "cvs",
    "cypress",
    "deno",
    "dpkg",
    "esbuild",
    "eslint",
    "flake8",
    "fnm",
    "fossil",
    "gh",
    "git",
    "git-filter-repo",
    "git-lfs",
    "glab",
    "gmake",
    "hg",
    "hub",
    "isort",
    "jest",
    "jj",
    "jupyter",
    "lazygit",
    "make",
    "mamba",
    "maturin",
    "mypy",
    "node",
    "npm",
    "npx",
    "nvm",
    "nx",
    "pdm",
    "pip",
    "pip3",
    "pipx",
    "playwright",
    "pnpm",
    "pnpx",
    "poetry",
    "pre-commit",
    "prettier",
    "pyenv",
    "pylint",
    "pyright",
    "pytest",
    "python",
    "python3",
    "rpm",
    "ruff",
    "rustc",
    "rustfmt",
    "rustup",
    "sccache",
    "svn",
    "tea",
    "tig",
    "tox",
    "trunk",
    "tsc",
    "tsx",
    "turbo",
    "uv",
    "virtualenv",
    "vite",
    "vitest",
    "volta",
    "wasm-pack",
    "webpack",
    "yarn",
];

const PROGRAMMING_LANGUAGES: &[&str] = &[
    "bun", "c89", "c99", "cc", "clang", "deno", "g++", "gcc", "jupyter", "node", "python",
    "python3", "rustc", "tsc", "tsx",
];

const PROGRAMMING_LANGUAGE_SHELLS: &[&str] = &[
    "ash", "bash", "csh", "dash", "hush", "ksh", "sh", "tcsh", "zsh",
];

const BUILD_TOOLS: &[&str] = &[
    "bmake",
    "cargo",
    "esbuild",
    "gmake",
    "ko",
    "make",
    "maturin",
    "nx",
    "rustc",
    "sccache",
    "trunk",
    "tsc",
    "turbo",
    "vite",
    "wasm-pack",
    "webpack",
];

const PACKAGE_MANAGEMENT: &[&str] = &[
    "apk", "apt", "apt-get", "bun", "bunx", "cargo", "conda", "dpkg", "fnm", "mamba", "npm", "npx",
    "nvm", "pdm", "pip", "pip3", "pipx", "pnpm", "pnpx", "poetry", "pyenv", "rpm", "rustup", "uv",
    "volta", "yarn",
];

const VERSION_CONTROL: &[&str] = &[
    "bfg",
    "cvs",
    "fossil",
    "gh",
    "git",
    "git-filter-repo",
    "git-lfs",
    "glab",
    "hg",
    "hub",
    "jj",
    "lazygit",
    "pre-commit",
    "svn",
    "tea",
    "tig",
];

const UTILITIES: &[&str] = &[
    ":",
    "[",
    "[[",
    "]]",
    "apropos",
    "basename",
    "bc",
    "busybox",
    "cal",
    "cat",
    "cd",
    "chdir",
    "clear",
    "cp",
    "date",
    "dc",
    "df",
    "dir",
    "dirname",
    "du",
    "echo",
    "env",
    "expr",
    "factor",
    "false",
    "file",
    "find",
    "groups",
    "id",
    "info",
    "install",
    "jq",
    "journalctl",
    "less",
    "link",
    "ln",
    "logname",
    "systemctl",
    "ls",
    "man",
    "mkdir",
    "more",
    "mv",
    "ncal",
    "numfmt",
    "primes",
    "print",
    "printf",
    "pwd",
    "readlink",
    "realpath",
    "reset",
    "rm",
    "rmdir",
    "seq",
    "sleep",
    "so",
    "stdbuf",
    "stty",
    "tee",
    "test",
    "time",
    "timeout",
    "touch",
    "true",
    "tty",
    "uname",
    "users",
    "usleep",
    "vdir",
    "w",
    "watch",
    "whatis",
    "whereis",
    "which",
    "who",
    "whoami",
    "xargs",
    "yes",
];

const DNS: &[&str] = &["dig", "dog"];

const REMOTE_ACCESS: &[&str] = &[
    "cloudflared",
    "cu",
    "ftp",
    "lftp",
    "mitmproxy",
    "mosh",
    "ncat",
    "netcat",
    "ngrok",
    "openvpn",
    "ppp",
    "pppd",
    "proxychains",
    "rcp",
    "rlogin",
    "rsh",
    "scp",
    "sftp",
    "socat",
    "ssh",
    "ssh-add",
    "ssh-agent",
    "ssh-copy-id",
    "ssh-keygen",
    "ssh-keyscan",
    "sshuttle",
    "stunnel",
    "tailscale",
    "telnet",
    "torsocks",
    "wg",
    "wg-quick",
];

const TRANSFERS: &[&str] = &[
    "aria2c", "curl", "fetch", "ftp", "ftpget", "ftpput", "http", "https", "lftp", "rclone",
    "rsync", "tftp", "wget", "xh",
];

const HTTP: &[&str] = &[
    "aria2c", "caddy", "curl", "fetch", "haproxy", "http", "httpd", "https", "nginx", "traefik",
    "wget", "xh",
];

const SECURITY: &[&str] = &[
    "bandit",
    "cargo-audit",
    "cargo-deny",
    "certbot",
    "checkov",
    "fail2ban-client",
    "firewall-cmd",
    "gitleaks",
    "ip6tables",
    "ipfw",
    "iptables",
    "masscan",
    "nft",
    "nmap",
    "pfctl",
    "rustscan",
    "tfsec",
    "ufw",
];

const SECRETS: &[&str] = &[
    "age",
    "kubeseal",
    "ansible-vault",
    "aws-vault",
    "gitleaks",
    "sops",
    "vault",
];

const CONTAINERS: &[&str] = &[
    "buildah",
    "colima",
    "crictl",
    "crun",
    "ctr",
    "docker",
    "docker-compose",
    "incus",
    "k3d",
    "k3s",
    "kind",
    "ko",
    "lxc",
    "minikube",
    "nerdctl",
    "orbctl",
    "podman",
    "podman-compose",
    "runc",
    "skopeo",
];

const ORCHESTRATION: &[&str] = &[
    "argocd",
    "consul",
    "docker-compose",
    "eksctl",
    "etcdctl",
    "flux",
    "helm",
    "helmfile",
    "istioctl",
    "k3d",
    "k3s",
    "k9s",
    "kind",
    "kubectl",
    "kubectx",
    "kubens",
    "kubeseal",
    "kustomize",
    "linkerd",
    "minikube",
    "nomad",
    "podman-compose",
    "skaffold",
    "stern",
    "tilt",
    "velero",
];

const CLOUD_IAC: &[&str] = &[
    "ansible-lint",
    "aws",
    "aws-vault",
    "az",
    "azd",
    "bq",
    "cdk",
    "checkov",
    "doctl",
    "eksctl",
    "firebase",
    "flyctl",
    "gcloud",
    "gsutil",
    "hcloud",
    "heroku",
    "infracost",
    "netlify",
    "oci",
    "pulumi",
    "railway",
    "sam",
    "supabase",
    "terraform",
    "terragrunt",
    "tflint",
    "tfsec",
    "tofu",
    "vercel",
    "wrangler",
];

const DEPLOYMENT: &[&str] = &[
    "ansible",
    "ansible-galaxy",
    "ansible-playbook",
    "argocd",
    "chef",
    "consul",
    "flux",
    "flyctl",
    "helm",
    "helmfile",
    "heroku",
    "netlify",
    "nomad",
    "packer",
    "puppet",
    "railway",
    "salt",
    "skaffold",
    "tilt",
    "vercel",
];

const VIRTUALIZATION: &[&str] = &[
    "colima",
    "incus",
    "lima",
    "limactl",
    "lxc",
    "multipass",
    "qemu-img",
    "qemu-system-x86_64",
    "vagrant",
    "vboxmanage",
    "virsh",
    "virt-install",
];

const SYSTEM_ADMINISTRATION: &[&str] = &[
    "addgroup",
    "adduser",
    "at",
    "atq",
    "atrm",
    "batch",
    "blkid",
    "busybox",
    "chattr",
    "chcon",
    "chflags",
    "chgrp",
    "chkgrp",
    "chmod",
    "chown",
    "chpass",
    "chpasswd",
    "chroot",
    "cron",
    "crond",
    "crontab",
    "delgroup",
    "deluser",
    "depmod",
    "dmesg",
    "doas",
    "ethtool",
    "extattr",
    "extattrctl",
    "fdisk",
    "findfs",
    "fsck",
    "fsck.minix",
    "fsck_ffs",
    "fsck_msdosfs",
    "growfs",
    "halt",
    "init",
    "insmod",
    "iw",
    "kldstat",
    "login",
    "logread",
    "losetup",
    "mkdosfs",
    "mkfs",
    "mkfs.ext4",
    "mkfs.minix",
    "mkfs.vfat",
    "mkfs.xfs",
    "mkswap",
    "modprobe",
    "mount",
    "ndp",
    "newfs",
    "newfs_msdos",
    "newgrp",
    "nmcli",
    "passwd",
    "pivot_root",
    "poweroff",
    "pw",
    "quota",
    "reboot",
    "rmmod",
    "runcon",
    "rwhod",
    "setcap",
    "setfacl",
    "shutdown",
    "su",
    "sudo",
    "sulogin",
    "swapoff",
    "swapon",
    "switch_root",
    "sysctl",
    "syslogd",
    "tunefs",
    "umount",
    "vigr",
    "vipw",
    "zzz",
];

const MONITORING: &[&str] = &[
    "dmesg",
    "fping",
    "free",
    "fstat",
    "ifmcstat",
    "iperf",
    "iperf3",
    "kdump",
    "kldstat",
    "ktrace",
    "ktrdump",
    "lsof",
    "masscan",
    "mtr",
    "netstat",
    "nmap",
    "nmeter",
    "procstat",
    "ps",
    "pstat",
    "rustscan",
    "sockstat",
    "ss",
    "systat",
    "tcpdump",
    "top",
    "tracepath",
    "traceroute6",
    "truss",
    "tshark",
    "uptime",
    "vmstat",
    "w",
    "watch",
];

pub(super) fn explicit_tags(name: &str) -> CommandTagSet {
    let mut tags = CommandTagSet::EMPTY;
    for (tag, names) in [
        (CommandTag::Filesystem, FILESYSTEM),
        (CommandTag::TextProcessing, TEXT_PROCESSING),
        (CommandTag::ArchivesCompression, ARCHIVES_COMPRESSION),
        (CommandTag::Encoding, ENCODING),
        (CommandTag::Cryptography, CRYPTOGRAPHY),
        (CommandTag::Hashing, HASHING),
        (CommandTag::Parsers, PARSERS),
        (CommandTag::Development, DEVELOPMENT),
        (CommandTag::ProgrammingLanguages, PROGRAMMING_LANGUAGES),
        (
            CommandTag::ProgrammingLanguageShells,
            PROGRAMMING_LANGUAGE_SHELLS,
        ),
        (CommandTag::BuildTools, BUILD_TOOLS),
        (CommandTag::PackageManagement, PACKAGE_MANAGEMENT),
        (CommandTag::VersionControl, VERSION_CONTROL),
        (CommandTag::Utilities, UTILITIES),
        (CommandTag::Dns, DNS),
        (CommandTag::RemoteAccess, REMOTE_ACCESS),
        (CommandTag::Transfers, TRANSFERS),
        (CommandTag::Http, HTTP),
        (CommandTag::Security, SECURITY),
        (CommandTag::Secrets, SECRETS),
        (CommandTag::Containers, CONTAINERS),
        (CommandTag::Orchestration, ORCHESTRATION),
        (CommandTag::CloudIac, CLOUD_IAC),
        (CommandTag::Deployment, DEPLOYMENT),
        (CommandTag::Virtualization, VIRTUALIZATION),
        (CommandTag::SystemAdministration, SYSTEM_ADMINISTRATION),
        (CommandTag::Monitoring, MONITORING),
    ] {
        if names.contains(&name) {
            tags = tags.union(CommandTagSet::from_tag(tag));
        }
    }
    tags
}

const MAX_PRIMARY_TAGS: usize = 3;

/// Resolve command tags from curated primary-purpose lists and catalog intents.
pub(crate) fn tags_for(
    name: &str,
    family: CoreutilFamily,
    intents: &[CatalogIntent],
) -> CommandTagSet {
    let mut tags = explicit_tags(name);
    let mut add = |tag: CommandTag| {
        if tags.len() < MAX_PRIMARY_TAGS && !tags.contains(tag) {
            tags = tags.union(CommandTagSet::from_tag(tag));
        }
    };
    let has = |wanted: &[CatalogIntent]| intents.iter().any(|intent| wanted.contains(intent));
    if has(&[
        CatalogIntent::ReadFiles,
        CatalogIntent::WriteFiles,
        CatalogIntent::ModifyFiles,
        CatalogIntent::DeleteFiles,
    ]) {
        add(CommandTag::FileOperations);
    }
    if has(&[
        CatalogIntent::NetworkSend,
        CatalogIntent::NetworkReceive,
        CatalogIntent::DnsResolve,
        CatalogIntent::NetworkListen,
    ]) {
        add(CommandTag::Network);
    }
    if has(&[CatalogIntent::DnsResolve]) {
        add(CommandTag::Dns);
    }
    if has(&[CatalogIntent::ProcessControl]) {
        add(CommandTag::ProcessManagement);
    }
    if family == CoreutilFamily::ShellBuiltin {
        add(CommandTag::ShellBuiltins);
    }
    if tags.is_empty() {
        tags = CommandTagSet::from_tag(if family == CoreutilFamily::ShellBuiltin {
            CommandTag::ShellBuiltins
        } else {
            CommandTag::Utilities
        });
    }
    tags
}
