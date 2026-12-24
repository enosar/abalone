//! Layer 2 command catalog covering GNU coreutils, BSD coreutils, BusyBox
//! applets, sh/bash/zsh/ash built-ins, and an additional top-250 external list.

mod sources;
mod tags;

pub use crate::vocab::CommandTag;
pub use tags::CommandTagSet;

pub use sources::{
    BSD_COREUTILS, BUSYBOX_APPLETS, GNU_COREUTILS, SHELL_ASH_BUILTINS, SHELL_BASH_BUILTINS,
    SHELL_BUILTINS, SHELL_SH_BUILTINS, SHELL_ZSH_BUILTINS, TOP_250_COMMANDS,
};

use crate::coreutils::CoreutilFamily;
use crate::vocab::{EnvironmentFlavor, NetworkOperation};

/// Common flags listed for cataloged commands when no narrower set is needed.
pub const DEFAULT_COMMON_FLAGS: &[&str] = &["-h", "--help", "-v", "--verbose", "-q", "--quiet"];

pub(crate) const DANGER_NONE: &[&str] = &[];
pub(crate) const DANGER_FORCE: &[&str] = &["-f", "--force", "-r", "-R", "--recursive"];
pub(crate) const DANGER_DELETE: &[&str] = &[
    "-r",
    "-R",
    "-f",
    "--force",
    "--recursive",
    "--no-preserve-root",
];
pub(crate) const DANGER_PERM: &[&str] = &["-R", "--recursive", "777", "a+rwx"];
pub(crate) const DANGER_SED: &[&str] = &["-i", "--in-place", "-e"];
pub(crate) const DANGER_FIND: &[&str] = &["-exec", "-execdir", "-ok", "-delete"];
pub(crate) const DANGER_ENV: &[&str] = &["-i", "--ignore-environment"];
pub(crate) const DANGER_TEE: &[&str] = &["-a", "--append"];
pub(crate) const DANGER_SIGNAL: &[&str] = &["-9", "-KILL", "-SIGKILL"];
pub(crate) const DANGER_CURL: &[&str] = &["-k", "--insecure", "-d", "--data", "-X"];
pub(crate) const DANGER_WGET: &[&str] = &["--no-check-certificate", "-O"];

const SHARED_UTILITIES: &[&str] = &[
    "sed", "awk", "gawk", "nawk", "mawk", "find", "xargs", "env", "tee",
];

/// Standardized catalog intent categories (primary intent first in entries).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CatalogIntent {
    ReadFiles,
    WriteFiles,
    ModifyFiles,
    DeleteFiles,
    NetworkSend,
    NetworkReceive,
    DnsResolve,
    NetworkListen,
    ProcessControl,
    PrivilegeEscalation,
    ArbitraryExec,
    SystemInspect,
    TextOutput,
    ControlFlowCheck,
    VariableAssignment,
    ExternalCommand,
}

impl CatalogIntent {
    /// Return the canonical snake_case intent name.
    #[must_use]
    pub fn as_str(&self) -> &'static str {
        match self {
            CatalogIntent::ReadFiles => "read_files",
            CatalogIntent::WriteFiles => "write_files",
            CatalogIntent::ModifyFiles => "modify_files",
            CatalogIntent::DeleteFiles => "delete_files",
            CatalogIntent::NetworkSend => "network_send",
            CatalogIntent::NetworkReceive => "network_receive",
            CatalogIntent::DnsResolve => "dns_resolve",
            CatalogIntent::NetworkListen => "network_listen",
            CatalogIntent::ProcessControl => "process_control",
            CatalogIntent::PrivilegeEscalation => "privilege_escalation",
            CatalogIntent::ArbitraryExec => "arbitrary_exec",
            CatalogIntent::SystemInspect => "system_inspect",
            CatalogIntent::TextOutput => "text_output",
            CatalogIntent::ControlFlowCheck => "control_flow_check",
            CatalogIntent::VariableAssignment => "variable_assignment",
            CatalogIntent::ExternalCommand => "external_command",
        }
    }

    /// Map catalog network intents to their standardized network operation.
    #[must_use]
    pub fn network_operation(&self) -> Option<NetworkOperation> {
        match self {
            CatalogIntent::NetworkSend => Some(NetworkOperation::Send),
            CatalogIntent::NetworkReceive => Some(NetworkOperation::Receive),
            CatalogIntent::DnsResolve => Some(NetworkOperation::Resolve),
            CatalogIntent::NetworkListen => Some(NetworkOperation::Listen),
            _ => None,
        }
    }
}

/// Public command metadata resolved from the Layer 2 catalog.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CatalogEntry {
    pub name: &'static str,
    pub family: CoreutilFamily,
    pub base_risk: u8,
    pub intents: &'static [CatalogIntent],
    pub flavor: EnvironmentFlavor,
    pub default_port: Option<u16>,
    pub common_flags: &'static [&'static str],
    pub dangerous_flags: &'static [&'static str],
    pub tags: CommandTagSet,
}

impl CatalogEntry {
    /// Return deduplicated standardized network operations for this command.
    #[must_use]
    pub fn network_operations(&self) -> Vec<NetworkOperation> {
        let mut ops = Vec::new();
        for intent in self.intents {
            if let Some(op) = intent.network_operation() {
                if !ops.contains(&op) {
                    ops.push(op);
                }
            }
        }
        ops
    }

    /// Returns `true` when the command has a network intent.
    #[must_use]
    pub fn network_capable(&self) -> bool {
        !self.network_operations().is_empty()
    }

    /// Returns `true` when the command carries `tag`.
    #[must_use]
    pub fn has_tag(&self, tag: CommandTag) -> bool {
        self.tags.contains(tag)
    }

    /// Return canonical tag names in declaration order.
    #[must_use]
    pub fn tag_names(&self) -> Vec<&'static str> {
        self.tags.names()
    }
}

/// Internal static command specification (family/flavor are resolved at lookup).
#[derive(Debug, Clone, Copy)]
pub(crate) struct Spec {
    pub(crate) name: &'static str,
    pub(crate) base_risk: u8,
    pub(crate) intents: &'static [CatalogIntent],
    pub(crate) default_port: Option<u16>,
    pub(crate) dangerous_flags: &'static [&'static str],
}

mod specs;

pub(crate) fn lookup_spec(name: &str) -> Option<Spec> {
    specs::lookup_spec(name)
}

fn in_list(list: &[&str], name: &str) -> bool {
    list.contains(&name)
}

fn flavor_available(name: &str, flavor: EnvironmentFlavor) -> bool {
    match flavor {
        EnvironmentFlavor::Auto => false,
        EnvironmentFlavor::Gnu => in_list(GNU_COREUTILS, name),
        EnvironmentFlavor::Bsd => in_list(BSD_COREUTILS, name),
        EnvironmentFlavor::BusyBox => in_list(BUSYBOX_APPLETS, name),
    }
}

fn family_for(name: &str) -> CoreutilFamily {
    if in_list(SHELL_BUILTINS, name) {
        CoreutilFamily::ShellBuiltin
    } else if in_list(SHARED_UTILITIES, name)
        || (in_list(GNU_COREUTILS, name) && in_list(BSD_COREUTILS, name))
    {
        CoreutilFamily::SharedCoreutils
    } else if in_list(GNU_COREUTILS, name) {
        CoreutilFamily::GnuCoreutils
    } else if in_list(BSD_COREUTILS, name) {
        CoreutilFamily::BsdCoreutils
    } else if in_list(BUSYBOX_APPLETS, name) {
        CoreutilFamily::BusyBox
    } else {
        CoreutilFamily::External
    }
}

fn has_external_inventory_entry(name: &str) -> bool {
    in_list(SHARED_UTILITIES, name)
        || in_list(GNU_COREUTILS, name)
        || in_list(BSD_COREUTILS, name)
        || in_list(BUSYBOX_APPLETS, name)
        || in_list(&TOP_250_COMMANDS, name)
}

fn resolve_flavor(name: &str, hint: EnvironmentFlavor) -> EnvironmentFlavor {
    if !hint.is_auto() && flavor_available(name, hint) {
        return hint;
    }
    if hint.is_auto() && in_list(SHELL_BUILTINS, name) {
        return EnvironmentFlavor::Auto;
    }
    if in_list(GNU_COREUTILS, name) {
        EnvironmentFlavor::Gnu
    } else if in_list(BSD_COREUTILS, name) {
        EnvironmentFlavor::Bsd
    } else if in_list(BUSYBOX_APPLETS, name) {
        EnvironmentFlavor::BusyBox
    } else {
        EnvironmentFlavor::Auto
    }
}

/// Return all cataloged command names in deterministic order.
#[must_use]
pub fn catalog_names() -> Vec<&'static str> {
    specs::all_names()
}

/// Look up command metadata using the default automatic environment flavor.
#[must_use]
pub fn lookup_catalog_entry(name: &str) -> Option<CatalogEntry> {
    lookup_catalog_entry_with_flavor(name, EnvironmentFlavor::Auto)
}

/// Look up command metadata with an explicit environment flavor hint.
#[must_use]
pub fn lookup_catalog_entry_with_flavor(
    name: &str,
    flavor: EnvironmentFlavor,
) -> Option<CatalogEntry> {
    let clean = name.rsplit('/').next().unwrap_or(name);
    let spec = lookup_spec(clean)?;
    let family = family_for(clean);
    Some(CatalogEntry {
        name: spec.name,
        family,
        base_risk: spec.base_risk,
        intents: spec.intents,
        flavor: resolve_flavor(clean, flavor),
        default_port: spec.default_port,
        common_flags: DEFAULT_COMMON_FLAGS,
        dangerous_flags: spec.dangerous_flags,
        tags: tags::tags_for(clean, family, spec.intents),
    })
}

/// Look up external-executable metadata for a catalog shell builtin name.
///
/// Returns `None` when the name has no external executable catalog entry, so
/// callers must fall back to conservative external classification instead of
/// reusing shell-builtin-only intents.
pub(crate) fn lookup_external_catalog_entry_with_flavor(
    name: &str,
    flavor: EnvironmentFlavor,
) -> Option<CatalogEntry> {
    let clean = name.rsplit('/').next().unwrap_or(name);
    if !has_external_inventory_entry(clean) {
        return None;
    }
    let mut entry = lookup_catalog_entry_with_flavor(clean, flavor)?;
    entry.family = CoreutilFamily::External;
    Some(entry)
}

/// Convenience lookup for a command's base risk score.
#[must_use]
pub fn lookup_non_coreutil_risk(name: &str) -> Option<u8> {
    lookup_catalog_entry(name).map(|entry| entry.base_risk)
}

/// Return all catalog flavors that contain `name`.
#[must_use]
pub fn available_flavors(name: &str) -> Vec<EnvironmentFlavor> {
    let clean = name.rsplit('/').next().unwrap_or(name);
    let mut flavors = Vec::new();
    for flavor in [
        EnvironmentFlavor::Gnu,
        EnvironmentFlavor::Bsd,
        EnvironmentFlavor::BusyBox,
    ] {
        if flavor_available(clean, flavor) {
            flavors.push(flavor);
        }
    }
    flavors
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn source_inventories_are_cataloged() {
        for name in GNU_COREUTILS
            .iter()
            .chain(BSD_COREUTILS.iter())
            .chain(BUSYBOX_APPLETS.iter())
            .chain(SHELL_BUILTINS.iter())
            .chain(TOP_250_COMMANDS.iter())
        {
            let entry = lookup_catalog_entry(name)
                .unwrap_or_else(|| panic!("catalog missing source command `{name}`"));
            assert!(!entry.intents.is_empty(), "no intents for `{name}`");
            assert!(
                !entry.common_flags.is_empty(),
                "no common flags for `{name}`"
            );
            assert!(!entry.tags.is_empty(), "no tags for `{name}`");
            assert!(
                entry.tags.len() <= 3,
                "expected primary-purpose tags (<=3) for `{name}`, got {:?}",
                entry.tags
            );
        }
    }

    #[test]
    fn tag_vocabulary_is_complete_and_unique() {
        assert_eq!(CommandTag::ALL.len(), 31);
        let names = CommandTag::ALL
            .iter()
            .map(|tag| tag.as_str())
            .collect::<std::collections::HashSet<_>>();
        assert_eq!(names.len(), 31);
        let all = CommandTag::ALL
            .iter()
            .copied()
            .fold(CommandTagSet::EMPTY, |tags, tag| {
                tags.union(CommandTagSet::from_tag(tag))
            });
        assert_eq!(all.len(), 31);
        assert_eq!(CommandTagSet::from_tags(CommandTag::ALL), all);
        assert_eq!(all.names().len(), 31);
        assert!(!all.is_empty());
    }

    #[test]
    fn command_tags_capture_primary_purposes() {
        for (name, expected) in [
            (
                "base64",
                &[CommandTag::Encoding, CommandTag::FileOperations][..],
            ),
            (
                "openssl",
                &[
                    CommandTag::Cryptography,
                    CommandTag::Encoding,
                    CommandTag::FileOperations,
                ][..],
            ),
            (
                "sed",
                &[
                    CommandTag::TextProcessing,
                    CommandTag::Parsers,
                    CommandTag::FileOperations,
                ][..],
            ),
            (
                "grep",
                &[CommandTag::TextProcessing, CommandTag::Parsers][..],
            ),
            ("sh", &[CommandTag::ProgrammingLanguageShells][..]),
            ("bash", &[CommandTag::ProgrammingLanguageShells][..]),
            ("zsh", &[CommandTag::ProgrammingLanguageShells][..]),
            ("ash", &[CommandTag::ProgrammingLanguageShells][..]),
        ] {
            let tags = lookup_catalog_entry(name).unwrap().tags;
            for tag in expected {
                assert!(tags.contains(*tag), "{name} missing {tag:?}: {tags:?}");
            }
        }
        assert!(
            !lookup_catalog_entry("openssl")
                .unwrap()
                .tags
                .contains(CommandTag::Network),
            "openssl should keep primary purposes focused on crypto/encoding/file operations"
        );
        assert_eq!(
            lookup_catalog_entry("bash").unwrap().tag_names(),
            vec!["programming_language_shells"]
        );
        assert!(lookup_catalog_entry("git")
            .unwrap()
            .tags
            .contains(CommandTag::VersionControl));
        assert!(lookup_catalog_entry("curl")
            .unwrap()
            .tags
            .contains(CommandTag::Http));
        assert!(lookup_catalog_entry("dig")
            .unwrap()
            .tags
            .contains(CommandTag::Dns));
        assert!(lookup_catalog_entry("httpd")
            .unwrap()
            .tags
            .contains(CommandTag::Http));
        for manager in ["rustup", "nvm", "fnm", "volta", "pyenv"] {
            assert!(
                lookup_catalog_entry(manager)
                    .unwrap()
                    .tags
                    .contains(CommandTag::PackageManagement),
                "{manager} missing package_management"
            );
        }
        assert!(lookup_catalog_entry("bintrans")
            .unwrap()
            .tags
            .contains(CommandTag::Encoding));
        assert!(lookup_catalog_entry("enigma")
            .unwrap()
            .tags
            .contains(CommandTag::Cryptography));
        let mkdosfs = lookup_catalog_entry("mkdosfs").unwrap();
        assert!(mkdosfs.tags.contains(CommandTag::Filesystem));
        assert!(mkdosfs.tags.contains(CommandTag::SystemAdministration));
        for encoding in ["bintrans", "vis", "unvis"] {
            assert!(lookup_catalog_entry(encoding)
                .unwrap()
                .tags
                .contains(CommandTag::Encoding));
        }
        assert!(lookup_catalog_entry("bsdcat")
            .unwrap()
            .tags
            .contains(CommandTag::ArchivesCompression));
        assert!(lookup_catalog_entry("ansible-vault")
            .unwrap()
            .tags
            .contains(CommandTag::Cryptography));
        for audit in ["cargo-audit", "cargo-deny"] {
            assert!(lookup_catalog_entry(audit)
                .unwrap()
                .tags
                .contains(CommandTag::Security));
        }
        let kubeseal = lookup_catalog_entry("kubeseal").unwrap();
        assert!(kubeseal.tags.contains(CommandTag::Cryptography));
        assert!(kubeseal.tags.contains(CommandTag::Secrets));
    }

    #[test]
    fn every_spec_has_primary_tags_and_external_commands_are_explicit() {
        for group in specs::all_groups() {
            for spec in group {
                let family = family_for(spec.name);
                let tags = tags::tags_for(spec.name, family, spec.intents);
                assert!(
                    (1..=3).contains(&tags.len()),
                    "expected 1..=3 primary tags for `{}`, got {tags:?}",
                    spec.name
                );
                if family == CoreutilFamily::External {
                    assert!(
                        !tags::explicit_tags(spec.name).is_empty(),
                        "external command `{}` needs an explicit primary-purpose tag",
                        spec.name
                    );
                }
                if family == CoreutilFamily::ShellBuiltin {
                    assert!(
                        tags.contains(CommandTag::ShellBuiltins),
                        "shell builtin `{}` missing shell_builtins: {tags:?}",
                        spec.name
                    );
                }
            }
        }
    }

    #[test]
    fn flavor_hints_select_matching_catalog_intent_and_family_sources() {
        let gnu = lookup_catalog_entry_with_flavor("ls", EnvironmentFlavor::Gnu).unwrap();
        let bsd = lookup_catalog_entry_with_flavor("ls", EnvironmentFlavor::Bsd).unwrap();
        let busy = lookup_catalog_entry_with_flavor("ls", EnvironmentFlavor::BusyBox).unwrap();
        assert_eq!(gnu.flavor, EnvironmentFlavor::Gnu);
        assert_eq!(bsd.flavor, EnvironmentFlavor::Bsd);
        assert_eq!(busy.flavor, EnvironmentFlavor::BusyBox);
        assert_eq!(gnu.family, CoreutilFamily::SharedCoreutils);
        assert_eq!(
            lookup_catalog_entry_with_flavor("sha256sum", EnvironmentFlavor::Gnu)
                .unwrap()
                .family,
            CoreutilFamily::GnuCoreutils
        );
        assert_eq!(
            lookup_catalog_entry_with_flavor("md5", EnvironmentFlavor::Bsd)
                .unwrap()
                .family,
            CoreutilFamily::BsdCoreutils
        );
        assert_eq!(
            lookup_catalog_entry_with_flavor("ash", EnvironmentFlavor::BusyBox)
                .unwrap()
                .family,
            CoreutilFamily::BusyBox
        );
        assert_eq!(
            lookup_catalog_entry_with_flavor("echo", EnvironmentFlavor::Auto)
                .unwrap()
                .family,
            CoreutilFamily::ShellBuiltin
        );
    }

    #[test]
    fn catalog_specifications_are_unique() {
        let mut seen = std::collections::HashSet::new();
        for group in specs::all_groups() {
            for spec in group {
                assert!(
                    seen.insert(spec.name),
                    "duplicate catalog specification for `{}`",
                    spec.name
                );
            }
        }
    }

    #[test]
    fn key_network_and_utility_commands_are_cataloged() {
        for name in ["nc", "git", "tcpdump"] {
            let entry = lookup_catalog_entry(name).unwrap();
            assert!(
                !entry.intents.is_empty(),
                "expected standardized intents for `{name}`"
            );
        }
        assert!(TOP_250_COMMANDS.contains(&"nc"));
        assert!(TOP_250_COMMANDS.contains(&"git"));
        assert!(TOP_250_COMMANDS.contains(&"tcpdump"));
        let nc = lookup_catalog_entry("nc").unwrap();
        let nc_ops = nc.network_operations();
        assert!(nc_ops.contains(&NetworkOperation::Send));
        assert!(nc_ops.contains(&NetworkOperation::Receive));
        let dig = lookup_catalog_entry("dig").unwrap();
        assert_eq!(dig.network_operations(), vec![NetworkOperation::Resolve]);
        assert_eq!(dig.default_port, Some(53));
        let tcpdump = lookup_catalog_entry("tcpdump").unwrap();
        assert_eq!(
            tcpdump.network_operations(),
            vec![NetworkOperation::Receive]
        );
    }
}
