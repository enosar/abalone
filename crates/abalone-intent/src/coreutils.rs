use serde::{Deserialize, Serialize};

/// Classification of a command across GNU coreutils, BSD coreutils, shell builtins,
/// and general external commands.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum CoreutilFamily {
    /// Present in both GNU and BSD coreutils / POSIX base utilities.
    SharedCoreutils,
    /// GNU-specific coreutils or GNU userland conventions.
    GnuCoreutils,
    /// BSD-specific coreutils / utilities.
    BsdCoreutils,
    /// Shell builtin (`echo`, `cd`, `test`, `[`, `[[`, `export`, etc.).
    ShellBuiltin,
    /// Any other external command.
    External,
}

impl CoreutilFamily {
    /// Return the canonical snake_case name of this utility family.
    pub fn as_str(&self) -> &'static str {
        match self {
            CoreutilFamily::SharedCoreutils => "shared_coreutils",
            CoreutilFamily::GnuCoreutils => "gnu_coreutils",
            CoreutilFamily::BsdCoreutils => "bsd_coreutils",
            CoreutilFamily::ShellBuiltin => "shell_builtin",
            CoreutilFamily::External => "external",
        }
    }
}

/// Risk and classification metadata for a command.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CommandProfile {
    pub family: CoreutilFamily,
    pub base_risk: u8,
    pub dangerous_flags: &'static [&'static str],
}

/// Look up classification and base risk for any command name.
///
/// Unknown commands are still supported by the IR and validator and are
/// classified as `CoreutilFamily::External` with a moderate-high default risk.
pub fn classify_command(program: &str) -> CommandProfile {
    // Strip path prefix if invoked as `/bin/ls` or `/usr/local/bin/gfind`.
    let name = program.rsplit('/').next().unwrap_or(program);

    match name {
        // Shell builtins
        "echo" | "printf" | "true" | "false" | "pwd" | "test" | "[" | "[[" | ":" => {
            CommandProfile {
                family: CoreutilFamily::ShellBuiltin,
                base_risk: 2,
                dangerous_flags: &[],
            }
        }
        "cd" | "export" | "unset" | "local" | "readonly" | "set" | "shift" | "type" | "command"
        | "alias" | "unalias" | "bg" | "fg" | "jobs" | "wait" | "read" | "return" | "exit"
        | "break" | "continue" | "hash" | "ulimit" | "umask" => CommandProfile {
            family: CoreutilFamily::ShellBuiltin,
            base_risk: 10,
            dangerous_flags: &[],
        },
        "eval" | "exec" | "source" | "." => CommandProfile {
            family: CoreutilFamily::ShellBuiltin,
            base_risk: 70,
            dangerous_flags: &[],
        },

        // Read-only / inspection GNU & BSD coreutils
        "ls" | "cat" | "head" | "tail" | "wc" | "nl" | "od" | "cksum" | "sum" | "stat"
        | "readlink" | "uname" | "id" | "whoami" | "groups" | "date" | "cal" | "printenv"
        | "basename" | "dirname" | "tr" | "cut" | "paste" | "join" | "comm" | "diff" | "diff3"
        | "sdiff" | "cmp" | "sort" | "uniq" | "fold" | "fmt" | "pr" | "expand" | "unexpand"
        | "seq" | "grep" | "egrep" | "fgrep" | "which" | "whereis" | "whatis" | "apropos"
        | "expr" | "sleep" | "yes" | "tty" | "logname" | "users" | "who" | "df" | "du"
        | "uptime" | "w" | "last" | "pinky" | "getconf" | "pathchk" => CommandProfile {
            family: CoreutilFamily::SharedCoreutils,
            base_risk: 5,
            dangerous_flags: &[],
        },

        // GNU-specific coreutils
        "realpath" | "sha256sum" | "sha1sum" | "sha224sum" | "sha384sum" | "sha512sum"
        | "md5sum" | "b2sum" | "tac" | "rev" | "shuf" | "numfmt" | "nproc" | "hostid"
        | "dircolors" | "vdir" | "dir" | "ptx" | "tsort" | "base64" | "base32" | "basenc"
        | "factor" => CommandProfile {
            family: CoreutilFamily::GnuCoreutils,
            base_risk: 5,
            dangerous_flags: &[],
        },
        "stty" | "sync" => CommandProfile {
            family: CoreutilFamily::SharedCoreutils,
            base_risk: 15,
            dangerous_flags: &[],
        },
        "shred" | "stdbuf" | "timeout" => CommandProfile {
            family: CoreutilFamily::GnuCoreutils,
            base_risk: if name == "shred" { 65 } else { 20 },
            dangerous_flags: &["-u", "--remove", "-f", "--force"],
        },
        "chcon" | "runcon" => CommandProfile {
            family: CoreutilFamily::GnuCoreutils,
            base_risk: 50,
            dangerous_flags: &["-R", "--recursive"],
        },

        // BSD-specific coreutils & base utilities
        "md5" | "sha1" | "sha256" | "sha512" | "rmd160" | "shasum" | "jot" | "rs" | "lam"
        | "vis" | "unvis" | "hexdump" | "hd" | "column" | "col" | "colrm" | "look" | "ul"
        | "ncal" | "pagesize" | "fetch" | "fstat" | "systat" => CommandProfile {
            family: CoreutilFamily::BsdCoreutils,
            base_risk: 5,
            dangerous_flags: &[],
        },
        "chflags" => CommandProfile {
            family: CoreutilFamily::BsdCoreutils,
            base_risk: 45,
            dangerous_flags: &["-R", "uchg", "schg"],
        },
        "apply" => CommandProfile {
            family: CoreutilFamily::BsdCoreutils,
            base_risk: 35,
            dangerous_flags: &[],
        },

        // Text processors with in-place / script-exec flags
        "sed" => CommandProfile {
            family: CoreutilFamily::SharedCoreutils,
            base_risk: 15,
            dangerous_flags: &["-i", "--in-place", "-e"],
        },
        "awk" | "gawk" | "nawk" => CommandProfile {
            family: CoreutilFamily::SharedCoreutils,
            base_risk: 20,
            dangerous_flags: &[],
        },
        "find" => CommandProfile {
            family: CoreutilFamily::SharedCoreutils,
            base_risk: 15,
            dangerous_flags: &["-exec", "-execdir", "-ok", "-delete"],
        },
        "xargs" => CommandProfile {
            family: CoreutilFamily::SharedCoreutils,
            base_risk: 35,
            dangerous_flags: &["-I", "-i"],
        },
        "env" => CommandProfile {
            family: CoreutilFamily::SharedCoreutils,
            base_risk: 25,
            dangerous_flags: &["-i", "--ignore-environment"],
        },
        "tee" => CommandProfile {
            family: CoreutilFamily::SharedCoreutils,
            base_risk: 25,
            dangerous_flags: &["-a", "--append"],
        },

        // Mutating / filesystem coreutils
        "mkdir" | "mkfifo" | "mknod" | "touch" | "mktemp" | "cp" | "mv" | "ln" | "link"
        | "install" | "rmdir" | "split" | "csplit" | "truncate" => CommandProfile {
            family: CoreutilFamily::SharedCoreutils,
            base_risk: 30,
            dangerous_flags: &["-f", "--force", "-r", "-R", "--recursive"],
        },
        "chmod" | "chown" | "chgrp" => CommandProfile {
            family: CoreutilFamily::SharedCoreutils,
            base_risk: 45,
            dangerous_flags: &["-R", "--recursive", "777", "a+rwx"],
        },
        "rm" | "unlink" => CommandProfile {
            family: CoreutilFamily::SharedCoreutils,
            base_risk: 65,
            dangerous_flags: &[
                "-r",
                "-R",
                "-f",
                "--recursive",
                "--force",
                "--no-preserve-root",
            ],
        },
        "dd" => CommandProfile {
            family: CoreutilFamily::SharedCoreutils,
            base_risk: 70,
            dangerous_flags: &[],
        },
        "kill" | "nice" | "nohup" => CommandProfile {
            family: CoreutilFamily::SharedCoreutils,
            base_risk: 45,
            dangerous_flags: &["-9", "-KILL", "-SIGKILL"],
        },
        "chroot" | "su" | "sudo" | "doas" | "mkfs" | "mount" | "umount" => CommandProfile {
            family: CoreutilFamily::External,
            base_risk: 85,
            dangerous_flags: &[],
        },

        // All other external commands (check top-500 non-coreutils catalog first)
        _ => {
            if let Some(entry) = crate::catalog::lookup_catalog_entry(name) {
                CommandProfile {
                    family: CoreutilFamily::External,
                    base_risk: entry.base_risk,
                    dangerous_flags: entry.dangerous_flags,
                }
            } else {
                CommandProfile {
                    family: CoreutilFamily::External,
                    base_risk: 40,
                    dangerous_flags: &["-f", "--force", "-r", "-R", "--recursive"],
                }
            }
        }
    }
}
