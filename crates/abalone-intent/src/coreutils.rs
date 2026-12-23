use serde::{Deserialize, Serialize};

/// Classification of a command across GNU coreutils, BSD coreutils, BusyBox,
/// shell builtins, and general external commands.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum CoreutilFamily {
    /// Present in both GNU and BSD coreutils / POSIX base utilities.
    SharedCoreutils,
    /// GNU-specific coreutils or GNU userland conventions.
    GnuCoreutils,
    /// BSD-specific coreutils / utilities.
    BsdCoreutils,
    /// BusyBox applet.
    BusyBox,
    /// Shell builtin (`echo`, `cd`, `test`, `[`, `[[`, `export`, etc.).
    ShellBuiltin,
    /// Any other external command.
    External,
}

impl CoreutilFamily {
    /// Return the canonical snake_case name of this utility family.
    #[must_use]
    pub fn as_str(&self) -> &'static str {
        match self {
            CoreutilFamily::SharedCoreutils => "shared_coreutils",
            CoreutilFamily::GnuCoreutils => "gnu_coreutils",
            CoreutilFamily::BsdCoreutils => "bsd_coreutils",
            CoreutilFamily::BusyBox => "busybox",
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
/// Known commands come from the Layer 2 catalog (GNU coreutils, BSD coreutils,
/// BusyBox, shell built-ins, and the top-250 external list). Unknown commands
/// are classified as `CoreutilFamily::External` with a moderate-high default risk.
#[must_use]
pub fn classify_command(program: &str) -> CommandProfile {
    // Strip path prefix if invoked as `/bin/ls` or `/usr/local/bin/gfind`.
    let name = program.rsplit('/').next().unwrap_or(program);

    if let Some(entry) = crate::catalog::lookup_catalog_entry(name) {
        CommandProfile {
            family: entry.family,
            base_risk: entry.base_risk,
            dangerous_flags: entry.dangerous_flags,
        }
    } else {
        unmodeled_external_profile()
    }
}

/// Return the conservative profile for an external command without a modeled
/// catalog entry.
#[must_use]
pub fn unmodeled_external_profile() -> CommandProfile {
    CommandProfile {
        family: CoreutilFamily::External,
        base_risk: 40,
        dangerous_flags: &["-f", "--force", "-r", "-R", "--recursive"],
    }
}
