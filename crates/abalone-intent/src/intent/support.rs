use std::collections::HashSet;
use std::hash::{Hash, Hasher};

use super::*;

pub(super) fn extract_positional_args(args: &[IrWord]) -> Vec<String> {
    let mut out = Vec::new();
    let mut after_double_dash = false;
    for arg in args {
        let text = arg.display_text();
        if !after_double_dash && text == "--" {
            after_double_dash = true;
            continue;
        }
        if after_double_dash || !text.starts_with('-') || text == "-" {
            out.push(text);
        }
    }
    out
}

// Collect variable names and substitution presence from an `IrWord`.
pub(super) fn collect_word_effects(
    word: &IrWord,
    vars: &mut Vec<String>,
    vars_seen: &mut HashSet<String>,
    has_sub: &mut bool,
) {
    for part in &word.parts {
        collect_part_effects(part, vars, vars_seen, has_sub);
    }
}

// Recursively collect variable names and substitution presence from an `IrWordPart`.
pub(super) fn collect_part_effects(
    part: &IrWordPart,
    vars: &mut Vec<String>,
    vars_seen: &mut HashSet<String>,
    has_sub: &mut bool,
) {
    match part {
        IrWordPart::Variable(v) => {
            if !vars_seen.contains(&v.name) {
                vars_seen.insert(v.name.clone());
                vars.push(v.name.clone());
            }
            if let Some(modifier) = &v.modifier {
                for p in modifier.parts() {
                    collect_part_effects(p, vars, vars_seen, has_sub);
                }
            }
        }
        IrWordPart::CommandSub(_) | IrWordPart::ProcessSub { .. } => {
            *has_sub = true;
        }
        IrWordPart::DoubleQuoted(parts) => {
            for p in parts {
                collect_part_effects(p, vars, vars_seen, has_sub);
            }
        }
        IrWordPart::Literal(_)
        | IrWordPart::SingleQuoted(_)
        | IrWordPart::AnsiCQuoted(_)
        | IrWordPart::Arithmetic(_) => {}
    }
}

// Convert a syntax-level `IrRedirect` into a `RedirectIntent`.

/// Append `value` to a small bounded collection unless present.
///
/// Membership is linear, so callers must only use this for collections whose
/// length is bounded by a small catalog or clause count. Input-sized
/// collections must use the hash-backed helpers below instead.
pub(super) fn push_unique<T: PartialEq>(values: &mut Vec<T>, value: T) {
    if !values.contains(&value) {
        values.push(value);
    }
}

/// Append `value` to `values` in insertion order unless an equal value is
/// already in `seen`.
///
/// The set is hash-backed so input-sized collections avoid quadratic
/// membership checks; duplicate values do not allocate a clone.
pub(super) fn push_unique_owned<T: Eq + Hash + Clone>(
    values: &mut Vec<T>,
    seen: &mut HashSet<T>,
    value: T,
) {
    if !seen.contains(&value) {
        seen.insert(value.clone());
        values.push(value);
    }
}

/// Append an owned copy of `value` to `values` in insertion order unless
/// `seen` already contains it.
pub(super) fn push_unique_string(
    values: &mut Vec<String>,
    seen: &mut HashSet<String>,
    value: &str,
) {
    if !seen.contains(value) {
        let owned = value.to_string();
        seen.insert(owned.clone());
        values.push(owned);
    }
}

/// Append `value` to `values` unless an equal string is already in `seen`.
///
/// The set borrows the caller-owned string so unique values allocate only the
/// owned copy stored in the output vector.
pub(super) fn push_unique_str<'a>(
    values: &mut Vec<String>,
    seen: &mut HashSet<&'a str>,
    value: &'a str,
) {
    if seen.insert(value) {
        values.push(value.to_string());
    }
}

/// Append `intent` to `intents` in insertion order unless it was already seen.
pub(super) fn push_unique_intent(
    intents: &mut Vec<IntentKind>,
    seen: &mut HashSet<IntentKind>,
    intent: IntentKind,
) {
    if !seen.contains(&intent) {
        seen.insert(intent.clone());
        intents.push(intent);
    }
}

impl Hash for IntentKind {
    fn hash<H: Hasher>(&self, state: &mut H) {
        std::mem::discriminant(self).hash(state);
        match self {
            IntentKind::ReadFiles { targets } => targets.hash(state),
            IntentKind::WriteFiles { targets, append } => {
                targets.hash(state);
                append.hash(state);
            }
            IntentKind::ModifyFiles { targets, recursive } => {
                targets.hash(state);
                recursive.hash(state);
            }
            IntentKind::DeleteFiles {
                targets,
                recursive,
                force,
            } => {
                targets.hash(state);
                recursive.hash(state);
                force.hash(state);
            }
            IntentKind::NetworkSend {
                targets,
                domains,
                ip_addresses,
                ports,
            }
            | IntentKind::NetworkReceive {
                targets,
                domains,
                ip_addresses,
                ports,
            } => {
                targets.hash(state);
                domains.hash(state);
                ip_addresses.hash(state);
                ports.hash(state);
            }
            IntentKind::DnsResolve {
                domains,
                ip_addresses,
                ports,
            } => {
                domains.hash(state);
                ip_addresses.hash(state);
                ports.hash(state);
            }
            IntentKind::NetworkListen { ports } => ports.hash(state),
            IntentKind::ProcessControl { targets, signal } => {
                targets.hash(state);
                signal.hash(state);
            }
            IntentKind::PrivilegeEscalation => {}
            IntentKind::ArbitraryExec { runner } => runner.hash(state),
            IntentKind::SystemInspect => {}
            IntentKind::TextOutput => {}
            IntentKind::ControlFlowCheck => {}
            IntentKind::VariableAssignment => {}
            IntentKind::ExternalCommand => {}
        }
    }
}

pub(super) fn recursive_flag(flags: &[String]) -> bool {
    flags
        .iter()
        .any(|flag| matches!(flag.as_str(), "-r" | "-R" | "--recursive"))
}

pub(super) fn force_flag(flags: &[String]) -> bool {
    flags
        .iter()
        .any(|flag| matches!(flag.as_str(), "-f" | "--force"))
}

pub(super) fn append_flag(name: &str, flags: &[String]) -> bool {
    name == "tee"
        && flags
            .iter()
            .any(|flag| matches!(flag.as_str(), "-a" | "--append"))
}

pub(super) fn is_builtin_for_dialect(name: &str, dialect: ShellDialect) -> bool {
    let builtins: &[&str] = match dialect {
        ShellDialect::Sh | ShellDialect::Dash | ShellDialect::Ksh | ShellDialect::Mksh => {
            catalog::SHELL_SH_BUILTINS
        }
        ShellDialect::Bash => catalog::SHELL_BASH_BUILTINS,
        ShellDialect::Zsh => catalog::SHELL_ZSH_BUILTINS,
        ShellDialect::Ash => catalog::SHELL_ASH_BUILTINS,
        ShellDialect::Fish => return false,
    };
    if builtins.contains(&name) {
        return true;
    }
    matches!(
        dialect,
        ShellDialect::Sh
            | ShellDialect::Dash
            | ShellDialect::Ash
            | ShellDialect::Ksh
            | ShellDialect::Mksh
    ) && matches!(name, "echo" | "printf")
}
